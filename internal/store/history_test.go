package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// granting is a cluster whose role was written at t0 plus day and grants
// verbs on pods.
func granting(day int, verbs ...string) Snapshot {
	return Snapshot{Cluster: "kind", RBAC: rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{{
		ObjectMeta: metav1.ObjectMeta{Name: "grows", UID: "1", ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(t0.AddDate(0, 0, day), "rules")}},
		Rules:      []rbacv1.PolicyRule{{Verbs: verbs, APIGroups: []string{""}, Resources: []string{"pods"}}}}}}}
}

func readOf(s Snapshot, began time.Time) RBACRead {
	return RBACRead{Snapshot: s, ClusterUID: "uid-a", Began: began, Gap: rbac.GapFor(5 * time.Minute)}
}

func historyAt(t *testing.T, target string) (h rbac.History, found bool) {
	t.Helper()
	r, err := OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, _, found, err = r.History(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return h, found
}

// An unchanged read writes no body: a mark a test leaves in the stored one
// outlives it. A label alone writes one, since it moves the own time the
// next unread stretch is judged by.
func TestUnchangedReadWritesNoBody(t *testing.T) {
	eachStore(t, func(t *testing.T, _ string, w Writer, db *sql.DB) {
		start := time.Now().Add(-10 * time.Minute)
		var good []byte
		for i, c := range []struct {
			what string
			read Snapshot
			want ReadResult
		}{
			{"the first read", granting(0, "get"), ReadFolded},
			{"the same read", granting(0, "get"), ReadUnchanged},
			{"the same read again", granting(0, "get"), ReadUnchanged},
			{"a label", granting(1, "get"), ReadFolded},
			{"a verb", granting(2, "get", "list"), ReadFolded},
		} {
			if c.want == ReadUnchanged {
				if _, err := db.Exec(`UPDATE history SET body = sha256`); err != nil {
					t.Fatal(err)
				}
			}
			o := w.Observe(context.Background(), readOf(c.read, start.Add(time.Duration(i)*time.Minute)))
			if o.History != nil || o.Result != c.want {
				t.Fatalf("%s: %+v, want %s", c.what, o, c.want)
			}
			var body []byte
			if err := db.QueryRow(`SELECT body FROM history`).Scan(&body); err != nil {
				t.Fatal(err)
			}
			if wrote := len(body) != sha256.Size; wrote != (c.want == ReadFolded) {
				t.Errorf("%s: wrote a body: %v", c.what, wrote)
			}
			if c.want == ReadFolded {
				good = body
			} else if _, err := db.Exec(`UPDATE history SET body = $1`, good); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// racing is a store in which another collector writes the history each time
// this one has read it, as long as it has reads to write.
type racing struct {
	historyStatements
	other func()
	races int
	reads int
}

func (r *racing) readHistory(ctx context.Context, cluster string) (historyRow, time.Time, error) {
	row, now, err := r.historyStatements.readHistory(ctx, cluster)
	r.reads++
	if r.races > 0 {
		r.races--
		r.other()
	}
	return row, now, err
}

// A fold that lost the race is folded again onto what the other collector
// stored. After three losses the read is dropped, and the history is the
// other's. Its snapshot is stored all the same, since it is later.
func TestLostRaceIsFoldedAgain(t *testing.T) {
	for _, c := range []struct {
		races, reads int
		want         ReadResult
	}{{1, 2, ReadFolded}, {2, 3, ReadFolded}, {3, 3, ReadDropped}} {
		t.Run(fmt.Sprintf("races=%d", c.races), func(t *testing.T) {
			eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
				ctx := context.Background()
				var o observer
				switch s := w.(type) {
				case *sqliteStore:
					o = observer{db: db, st: s, name: target}
				case *pgStore:
					o = observer{db: db, st: s, name: target, limit: readTimeout}
				}
				start := time.Now().Add(-10 * time.Minute)
				if got := w.Observe(ctx, readOf(granting(0, "get"), start)); got.Result != ReadFolded {
					t.Fatalf("the first read: %+v", got)
				}
				others := 0
				race := &racing{historyStatements: o.st, races: c.races}
				race.other = func() {
					time.Sleep(clockStep)
					defer time.Sleep(clockStep)
					others++
					verbs := append([]string{"get"}, []string{"a", "b", "c"}[:others]...)
					if got := w.Observe(ctx, readOf(granting(0, verbs...), start.Add(time.Duration(others)*time.Minute))); got.Result != ReadFolded {
						t.Fatalf("read %d of the other collector: %+v", others, got)
					}
				}
				o.st = race
				last := readOf(granting(0, "get", "a", "z"), start.Add(8*time.Minute))
				last.Publish = true
				got := o.observe(ctx, last)
				if got.Result != c.want || got.History != nil || got.Snapshot != nil || race.reads != c.reads {
					t.Fatalf("%+v after %d reads of the history, want %s after %d", got, race.reads, c.want, c.reads)
				}

				h, _ := historyAt(t, target)
				var verbs []string
				for _, g := range h.Objects[0].Dated {
					verbs = append(verbs, strings.Join(g.Rules[0].Verbs, " "))
				}
				want := []string{"get", "a", "z"}
				if c.want == ReadDropped {
					want = []string{"get", "a", "b", "c"}
				}
				if !slices.Equal(verbs, want) {
					t.Errorf("verbs by age %q, want %q: a keeps the date of the other's read", verbs, want)
				}
				if s, found, err := read(t, target); err != nil || !found || len(s.RBAC.ClusterRoles[0].Rules[0].Verbs) != 3 {
					t.Errorf("snapshot found %v, %v: %+v", found, err, s.RBAC)
				}
			})
		})
	}
}

// One of the two parts of a read that cannot be stored does not stop the
// other, and the error says which it was.
func TestHistoryAndSnapshotFailApart(t *testing.T) {
	for _, table := range []string{"history", "snapshots"} {
		eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
			if _, err := db.Exec(`DROP TABLE ` + table); err != nil {
				t.Fatal(err)
			}
			for i, verb := range []string{"get", "list"} {
				r := readOf(granting(0, verb), time.Now().Add(time.Duration(i-2)*time.Minute))
				r.Publish = true
				o := w.Observe(context.Background(), r)
				failed, fine := o.History, o.Snapshot
				want := ReadFailed
				if table == "snapshots" {
					failed, fine, want = o.Snapshot, o.History, ReadFolded
				}
				if o.Result != want || fine != nil || failed == nil || !strings.Contains(failed.Error(), table) {
					t.Fatalf("without the table %s: %+v", table, o)
				}
				h, kept := historyAt(t, target)
				s, stored, err := read(t, target)
				if err != nil || kept == stored || kept != (table == "snapshots") {
					t.Fatalf("without the table %s: history kept %v, snapshot stored %v, %v", table, kept, stored, err)
				}
				if kept && h.Objects[0].Dated[0].Rules[0].Verbs[0] != verb || stored && s.RBAC.ClusterRoles[0].Rules[0].Verbs[0] != verb {
					t.Errorf("without the table %s the read of %s is not stored", table, verb)
				}
			}
		})
	}
}

// A database that 0.3.0 wrote has no table history: a reader finds none, and
// the collector's start adds the table and keeps the rest.
func TestHistoryBeforeTheCollectorMigrates(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		if err := publish(w, oneRole("a"), "uid-a", time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DROP TABLE history`); err != nil {
			t.Fatal(err)
		}
		if h, found := historyAt(t, target); found {
			t.Errorf("a database with no table: %+v", h)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		again, err := Open(target)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Close()
		if h, found := historyAt(t, target); found {
			t.Errorf("the start backfilled %+v", h)
		}
		if err := publish(again, oneRole("a"), "uid-a", time.Now()); err != nil {
			t.Fatal(err)
		}
		if h, found := historyAt(t, target); !found || len(h.Objects) != 1 {
			t.Errorf("after the first read: found %v, %+v", found, h)
		}
		if s, found, err := read(t, target); err != nil || !found || s.RBAC.ClusterRoles[0].Name != "a" {
			t.Errorf("the snapshot stored before: found %v, %v", found, err)
		}
	})
}

// A stored history that does not decode is an error for a reader and for the
// next fold, never a history that starts again: every date would be lost.
func TestDamagedHistoryIsAnError(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		if o := w.Observe(context.Background(), readOf(granting(0, "get"), time.Now().Add(-time.Minute))); o.History != nil {
			t.Fatal(o.History)
		}
		if _, err := db.Exec(`UPDATE history SET body = sha256`); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReadOnly(target)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, _, err = r.History(context.Background(), "kind")
		o := w.Observe(context.Background(), readOf(granting(0, "list"), time.Now()))
		for who, err := range map[string]error{"a reader": err, "a fold": o.History} {
			if err == nil || !strings.Contains(err.Error(), `stored history of cluster "kind"`) {
				t.Errorf("%s: %v", who, err)
			}
		}
	})
}

// A date is no older than the end of the audit log the store holds, which is
// ahead of a database clock that is behind the API server's.
func TestReadIsDatedNoEarlierThanTheLog(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, _ *sql.DB) {
		end := time.Now().Add(time.Minute).UTC()
		if err := w.Flush(context.Background(), nil, rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: t0, End: end}, rbac.Cursor{Source: "a"}); err != nil {
			t.Fatal(err)
		}
		if o := w.Observe(context.Background(), readOf(granting(0, "get"), time.Now())); o.History != nil {
			t.Fatal(o.History)
		}
		if h, _ := historyAt(t, target); !h.From.At.Equal(end) || !h.CheckedAt.Before(end) {
			t.Errorf("from %v, checked at %v; want from the log's end, %v, and checked before it", h.From, h.CheckedAt, end)
		}
	})
}

// A read whose connection ends is folded on a new one, whichever statement
// was cut and also when only the answer to a COMMIT was lost. It is never
// folded twice into two dates.
func TestPostgresReadAfterTheConnectionEnded(t *testing.T) {
	for _, c := range []struct {
		at  string
		how cut
	}{{"SELECT (extract", before}, {"SELECT (extract", answerLost}, {"INSERT INTO history", before}, {"UPDATE history", before}, {"COMMIT", before}, {"COMMIT", answerLost}} {
		p, target := newProxy(t, pgTarget(t))
		s := openPG(t, target)
		start := time.Now().Add(-10 * time.Minute)
		for i, verbs := range [][]string{{"get"}, {"get", "list"}} {
			cuts := 0
			p.set(func(sql string) cut {
				if strings.HasPrefix(sql, c.at) && cuts == 0 {
					cuts++
					return c.how
				}
				return pass
			})
			o := s.Observe(context.Background(), readOf(granting(0, verbs...), start.Add(time.Duration(i)*time.Minute)))
			p.set(nil)
			// The first read inserts the row, the second updates it.
			never := c.at == "INSERT INTO history" && i == 1 || c.at == "UPDATE history" && i == 0
			if o.History != nil || (cuts == 0) != never {
				t.Fatalf("%s cut %d times at read %d: %+v", c.at, cuts, i, o)
			}
			h, found := historyAt(t, target)
			if !found || len(h.Objects[0].Dated) != i+1 || h.Unbroken != h.From {
				t.Errorf("%s (%d) at read %d: found %v, %+v", c.at, c.how, i, found, h)
			}
		}
	}
}

// A history that another session holds costs the collector readTimeout. Its
// snapshot is stored, and the next flush commits.
func TestPostgresHistoryTimeout(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	defer func(d time.Duration) { readTimeout = d }(readTimeout)
	readTimeout = 300 * time.Millisecond
	tx, err := adminDB(t).Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE ` + schemaName(t, target) + `.history IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	r := readOf(granting(0, "get"), began)
	r.Publish = true
	if o := s.Observe(context.Background(), r); o.Result != ReadFailed || o.History == nil || o.Snapshot != nil || time.Since(began) > 5*time.Second {
		t.Fatalf("under a lock on history: %+v after %v; want the history to fail after about %v and the snapshot stored", o, time.Since(began), readTimeout)
	}
	if err := pgFlush(s, 1, 2); err != nil {
		t.Fatalf("the flush after it: %v", err)
	}
}

// Times are the database's. With its clock three hours off either way, a read
// that began ten minutes ago is ten minutes old, and dates what it finds now.
func TestPostgresHistoryIgnoresTheProcessClock(t *testing.T) {
	for _, skew := range []time.Duration{-3 * time.Hour, 3 * time.Hour} {
		target := skewedTarget(t, skew)
		began := time.Now().Add(-10 * time.Minute)
		if o := openPG(t, target).Observe(context.Background(), readOf(granting(0, "get"), began)); o.History != nil {
			t.Fatal(o.History)
		}
		r, err := OpenReadOnly(target)
		if err != nil {
			t.Fatal(err)
		}
		h, age, _, err := r.History(context.Background(), "kind")
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if off := h.CheckedAt.Sub(began.Add(skew)); off.Abs() > time.Minute || age < 10*time.Minute || age > 11*time.Minute {
			t.Errorf("clock off by %v: checked at %v, age %v", skew, h.CheckedAt, age)
		}
		if off := h.From.At.Sub(time.Now().Add(skew)); off.Abs() > time.Minute {
			t.Errorf("clock off by %v: dated from %v", skew, h.From)
		}
	}
}

func TestRoleName(t *testing.T) {
	for login, want := range map[string]string{"krg_collector": "krg_collector", "krg-collector": `"krg-collector"`, "Ops": `"Ops"`, `a"b@prod.iam`: `"a""b@prod.iam"`} {
		if got := roleName(login); got != want {
			t.Errorf("%s: %s, want %s", login, got, want)
		}
	}
}

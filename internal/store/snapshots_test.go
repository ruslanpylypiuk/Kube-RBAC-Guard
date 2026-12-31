package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// eachStore runs a test on a new database of each store, through the
// collector's handle and the database behind it.
func eachStore(t *testing.T, test func(t *testing.T, target string, w Writer, db *sql.DB)) {
	t.Run("sqlite", func(t *testing.T) {
		s := open(t)
		test(t, s.path, s, s.db)
	})
	t.Run("postgres", func(t *testing.T) {
		target := pgTarget(t)
		s := openPG(t, target)
		test(t, target, s, s.db)
	})
}

func oneRole(name string) Snapshot {
	return Snapshot{Cluster: "kind", Workloads: rbac.Workloads{Read: true},
		RBAC: rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: name}}}}}
}

// clockStep is longer than a step of SQLite's clock, which counts
// milliseconds. Two folds within one step share a date.
const clockStep = 2 * time.Millisecond

// publish gives w a read of a collector that publishes its snapshot. The next
// one gets a later time.
func publish(w Writer, s Snapshot, uid string, readAt time.Time) error {
	defer time.Sleep(clockStep)
	o := w.Observe(context.Background(), RBACRead{Snapshot: s, ClusterUID: uid, Began: readAt, Gap: rbac.GapFor(5 * time.Minute), Publish: true})
	return errors.Join(o.History, o.Snapshot)
}

func read(t *testing.T, target string) (StoredSnapshot, bool, error) {
	t.Helper()
	r, err := OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return r.Snapshot(context.Background(), "kind")
}

// The bodies of an unchanged snapshot are not written again: a mark a test
// leaves in the stored RBAC outlives the check, also when a pod came or went,
// and goes with a new grant.
func TestUnchangedSnapshotKeepsItsBody(t *testing.T) {
	eachStore(t, func(t *testing.T, _ string, w Writer, db *sql.DB) {
		put := func(name string, pods ...string) (body []byte) {
			t.Helper()
			s := oneRole(name)
			s.Workloads.Items = []rbac.Workload{{Namespace: "demo", Kind: "CronJob", Name: "nightly", Pods: pods}}
			if err := publish(w, s, "uid-a", time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT rbac FROM snapshots`).Scan(&body); err != nil {
				t.Fatal(err)
			}
			return body
		}
		put("a", "nightly-1")
		if _, err := db.Exec(`UPDATE snapshots SET rbac = sha256`); err != nil {
			t.Fatal(err)
		}
		if got := put("a", "nightly-1"); len(got) != sha256.Size {
			t.Errorf("storing the same snapshot wrote its RBAC again: %d bytes", len(got))
		}
		if got := put("a", "nightly-2"); len(got) != sha256.Size {
			t.Errorf("another pod wrote the RBAC again: %d bytes", len(got))
		}
		if got := put("b", "nightly-2"); len(got) == sha256.Size {
			t.Error("storing another role kept the old RBAC")
		}
	})
}

// What a 0.4.0 collector stored says nothing of the kinds it did not list, so
// they read as not listed. A 0.4.0 reader takes what this version stores: it
// decodes the column as it did, into the fields it knows.
func TestWorkloadsOfAnotherVersion(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		s := oneRole("a")
		s.Workloads.Items = []rbac.Workload{{Namespace: "demo", Kind: "CronJob", Name: "nightly", ServiceAccount: "app", Pods: []string{}, Schedule: "@daily", Suspended: true}}
		if err := publish(w, s, "uid-a", time.Now()); err != nil {
			t.Fatal(err)
		}
		var body []byte
		if err := db.QueryRow(`SELECT workloads FROM snapshots`).Scan(&body); err != nil {
			t.Fatal(err)
		}
		type workload040 struct {
			Namespace      string   `json:"namespace"`
			Kind           string   `json:"kind"`
			Name           string   `json:"name"`
			ServiceAccount string   `json:"serviceAccount"`
			Pods           []string `json:"pods"`
		}
		z, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var old []workload040
		dec := json.NewDecoder(z)
		if err := errors.Join(dec.Decode(&old), atEnd(dec)); err != nil || len(old) != 1 || old[0].ServiceAccount != "app" || old[0].Pods == nil {
			t.Errorf("0.4.0 reads %+v, %v", old, err)
		}
		// Without pods in it, 0.4.0 must not take an account for one that runs none.
		s.Workloads.Unlisted = rbac.PodKinds
		var podsRead bool
		if err := errors.Join(publish(w, s, "uid-a", time.Now()), db.QueryRow(`SELECT workloads_read FROM snapshots`).Scan(&podsRead)); err != nil || podsRead {
			t.Errorf("without pods 0.4.0 reads workloads_read %t, %v", podsRead, err)
		}

		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		if err := errors.Join(json.NewEncoder(zw).Encode([]workload040{{"demo", "CronJob", "nightly", "app", []string{"nightly-1"}}}), zw.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE snapshots SET workloads = $1, workloads_read = $2`, b.Bytes(), true); err != nil {
			t.Fatal(err)
		}
		got, _, err := read(t, target)
		if err != nil || !got.Workloads.Read || !slices.Equal(got.Workloads.Unlisted, rbac.WorkloadKinds) || len(got.Workloads.Items) != 1 || got.Workloads.Items[0].Pods[0] != "nightly-1" {
			t.Errorf("a 0.4.0 row reads %+v, %v; want its workload, and every kind unlisted", got.Workloads, err)
		}
	})
}

// A database that no collector of this version has opened has no table for
// snapshots, and so no snapshot. Its clusters are listed all the same, also
// when it is so old that a cluster has no identity.
func TestSnapshotBeforeTheCollectorMigrates(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, c Writer, db *sql.DB) {
		if _, err := db.Exec(`DROP TABLE snapshots`); err != nil {
			t.Fatal(err)
		}
		if s, found, err := read(t, target); found || err != nil {
			t.Errorf("got %+v, %v, %v; want none", s, found, err)
		}
		w := rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: t0, End: t0, EventsSeen: 1}
		if err := c.Flush(context.Background(), nil, w, rbac.Cursor{Source: "a"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`ALTER TABLE windows DROP COLUMN cluster_uid`); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReadOnly(target)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		infos, err := r.ClusterInfos(context.Background())
		if err != nil || len(infos) != 1 || infos[0].Name != "kind" || infos[0].UID != "" || !infos[0].End.Equal(t0) || !infos[0].RBACCheckedAt.IsZero() {
			t.Errorf("clusters %+v, %v; want kind with no RBAC", infos, err)
		}
	})
}

// A stored body that does not decode is an error, never a cluster with less
// RBAC than it has.
func TestDamagedSnapshotIsAnError(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		for column, what := range map[string]string{"rbac": "stored RBAC", "workloads": "stored workloads"} {
			if err := publish(w, oneRole(column), "uid-a", time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE snapshots SET ` + column + ` = sha256`); err != nil {
				t.Fatal(err)
			}
			if _, _, err := read(t, target); err == nil || !strings.Contains(err.Error(), what+` of cluster "kind"`) {
				t.Errorf("damaged %s: %v", column, err)
			}
			if _, err := db.Exec(`DELETE FROM snapshots`); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// flipSize changes the size of the plain text that a gzipped column ends
// with, which leaves the JSON in it whole.
func flipSize(t *testing.T, db *sql.DB, table, column string) {
	t.Helper()
	var body []byte
	if err := db.QueryRow(`SELECT ` + column + ` FROM ` + table).Scan(&body); err != nil {
		t.Fatal(err)
	}
	body[len(body)-1] ^= 0xff
	if _, err := db.Exec(`UPDATE `+table+` SET `+column+` = $1`, body); err != nil {
		t.Fatal(err)
	}
}

// A stored body is checked against its checksum, also when the damage leaves
// JSON that decodes.
func TestStoredBodiesAreCheckedToTheEnd(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		if err := publish(w, oneRole("r"), "uid-a", time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, column := range []string{"workloads", "rbac"} {
			flipSize(t, db, "snapshots", column)
			if _, _, err := read(t, target); !errors.Is(err, gzip.ErrChecksum) {
				t.Errorf("damaged %s: %v, want a checksum error", column, err)
			}
		}
		flipSize(t, db, "history", "body")
		r, err := OpenReadOnly(target)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, _, _, err := r.History(context.Background(), "kind"); !errors.Is(err, gzip.ErrChecksum) {
			t.Errorf("damaged history: %v, want a checksum error", err)
		}
	})
}

// A snapshot whose connection ends is stored on a new one, also when only
// the answer to its COMMIT was lost, since storing it again changes nothing.
func TestPostgresSnapshotAfterTheConnectionEnded(t *testing.T) {
	for _, c := range []struct {
		at  string
		how cut
	}{{"INSERT INTO snapshots", before}, {"COMMIT", before}, {"COMMIT", answerLost}} {
		p, target := newProxy(t, pgTarget(t))
		s := openPG(t, target)
		cuts := 0
		p.set(func(sql string) cut {
			if strings.HasPrefix(sql, c.at) && cuts == 0 {
				cuts++
				return c.how
			}
			return pass
		})
		err := publish(s, oneRole("a"), "uid-a", time.Now())
		p.set(nil)
		if err != nil || cuts != 1 {
			t.Errorf("%s cut %d times: %v, want the snapshot stored after one", c.at, cuts, err)
		}
		if got, found, err := read(t, target); err != nil || !found || got.RBAC.ClusterRoles[0].Name != "a" || got.Age > time.Minute {
			t.Errorf("%s: read back %+v, %v, %v", c.at, got, found, err)
		}
	}
}

// A database that does not answer costs the collector readTimeout, not its
// connection: the next flush commits.
func TestPostgresSnapshotTimeout(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	defer func(d time.Duration) { readTimeout = d }(readTimeout)
	readTimeout = 300 * time.Millisecond
	tx, err := adminDB(t).Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE ` + schemaName(t, target) + `.snapshots IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := publish(s, oneRole("a"), "uid-a", time.Now()); err == nil || time.Since(began) > 5*time.Second {
		t.Fatalf("a snapshot under a lock: %v after %v, want an error after about %v", err, time.Since(began), readTimeout)
	}
	if err := pgFlush(s, 1, 2); err != nil {
		t.Fatalf("the flush after it: %v", err)
	}
}

// skewedTarget is a pgTarget whose clock is off by skew.
func skewedTarget(t *testing.T, skew time.Duration) string {
	t.Helper()
	target := pgTarget(t)
	schema := schemaName(t, target)
	// The schema's clock_timestamp hides the server's from the store.
	if _, err := adminDB(t).Exec(fmt.Sprintf(`CREATE FUNCTION %s.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
		AS $$ SELECT pg_catalog.clock_timestamp() + interval '%d seconds' $$`, schema, int(skew.Seconds()))); err != nil {
		t.Fatal(err)
	}
	return withParam(t, target, "search_path", schema+",pg_catalog")
}

// The age is the database's, whatever the process's clock says: with the two
// three hours apart either way, RBAC read ten minutes ago is ten minutes old.
func TestPostgresSnapshotAgeIgnoresTheProcessClock(t *testing.T) {
	for _, skew := range []time.Duration{-3 * time.Hour, 3 * time.Hour} {
		target := skewedTarget(t, skew)
		s := openPG(t, target)
		readAt := time.Now().Add(-10 * time.Minute)
		if err := publish(s, oneRole("a"), "uid-a", readAt); err != nil {
			t.Fatal(err)
		}
		got, found, err := read(t, target)
		if err != nil || !found {
			t.Fatal(found, err)
		}
		if off := got.CheckedAt.Sub(readAt.Add(skew)); off.Abs() > time.Minute {
			t.Fatalf("checked at %v, want the database's time of the read, %v", got.CheckedAt, readAt.Add(skew))
		}
		if got.Age < 10*time.Minute || got.Age > 11*time.Minute {
			t.Errorf("database's clock off by %v: age %v, want 10m", skew, got.Age)
		}
	}
}

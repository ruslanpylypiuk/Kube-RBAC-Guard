package store

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// observed stores a flush, an exception and a read of the cluster kind.
func observed(t *testing.T, w Writer, x ExceptionWriter) {
	t.Helper()
	ctx := context.Background()
	if err := w.Flush(ctx, []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: t0, End: t0, EventsSeen: 1, EventsCounted: 1},
		rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	if err := x.Put(ctx, exception("x", rbac.BindingScope(), time.Time{})); err != nil {
		t.Fatal(err)
	}
	if o := w.Observe(ctx, readOf(granting(0, "get"), time.Now())); o.History != nil {
		t.Fatal(o.History)
	}
}

// A source that 0.3.0 wrote has no table history. The cluster is copied with
// the rest, and has no history in the target.
func TestCopyOfASourceWithoutTheTableHistory(t *testing.T) {
	eachStore(t, func(t *testing.T, target string, w Writer, db *sql.DB) {
		ctx := context.Background()
		observed(t, w, w.(ExceptionWriter))
		if _, err := db.Exec(`DROP TABLE history`); err != nil {
			t.Fatal(err)
		}
		x, err := ExportCluster(ctx, target, "kind")
		if err != nil {
			t.Fatal(err)
		}
		if len(x.Usage) != 1 || len(x.Cursors) != 1 || len(x.Exceptions) != 1 || !x.HistoryFrom().IsZero() {
			t.Fatalf("export %+v, want one row of each and no history", x)
		}
		to := filepath.Join(t.TempDir(), "to.db")
		if err := ImportCluster(ctx, to, x); err != nil {
			t.Fatal(err)
		}
		if h, found := historyAt(t, to); found {
			t.Errorf("the copy has the history %+v", h)
		}
	})
}

// A login that may not read the history of the source, or not write the one
// of the target, fails the copy with the grant it needs and writes nothing.
// So does a target that has no table for the history the source has. A cluster
// with no history needs no table.
func TestPostgresCopyByALoginWithoutTheHistory(t *testing.T) {
	ctx := context.Background()
	g := newGuideDB(t)
	owner := g.open(openPostgres, g.owner)
	observed(t, owner, owner)
	for _, q := range guideSQL(t, "### A login for each component") {
		g.run(g.db, strings.Replace(q, ", history", "", 1))
	}
	g.run(g.db, `GRANT SELECT ON cursors TO krg_report`, `GRANT SELECT, INSERT ON exceptions TO krg_collector`)
	as := func(login string) (string, Option) { return g.url(url.User(login)), PasswordFile(g.opts.passwordFile) }

	from, pw := as(g.report)
	_, err := ExportCluster(ctx, from, "kind", pw)
	if want := "permission denied for table history: GRANT SELECT ON history TO " + g.report + " (docs/deploy.md)"; err == nil || err.Error() != want {
		t.Fatalf("export without the grant: %v, want %s", err, want)
	}
	g.run(g.db, `GRANT SELECT ON history TO krg_report`)
	with, err := ExportCluster(ctx, from, "kind", pw)
	if err != nil || with.HistoryFrom().IsZero() {
		t.Fatalf("export with the grant: history from %v, %v", with.HistoryFrom(), err)
	}
	without := with
	without.history = historyRow{}

	g.run(g.db, `TRUNCATE usage, windows, cursors, exceptions, history`)
	to, pw := as(g.collector)
	refused := func(when, want string, x Export) {
		t.Helper()
		if err := ImportCluster(ctx, to, x, pw); err == nil || !strings.HasPrefix(err.Error(), want) ||
			!strings.HasSuffix(err.Error(), "GRANT SELECT, INSERT, UPDATE ON history TO "+g.collector+" (docs/deploy.md)") {
			t.Errorf("import %s: %v, want %s and the grant", when, err, want)
		}
		if err := g.db.QueryRow(`SELECT 1 FROM windows UNION ALL SELECT 1 FROM usage UNION ALL SELECT 1 FROM exceptions`).Scan(new(int)); err != sql.ErrNoRows {
			t.Errorf("import %s: the target holds rows of the cluster, %v", when, err)
		}
	}
	refused("without the grant", "permission denied for table history: ", with)
	// It cannot tell whether the target holds a history of the cluster.
	refused("of no history without the grant", "permission denied for table history: ", without)
	g.run(g.db, `DROP TABLE history`)
	refused("without the table", "there is no table history", with)
	if err := ImportCluster(ctx, to, without, pw); err != nil {
		t.Errorf("import of no history without the table: %v", err)
	}
}

// A copy between databases whose clocks are an hour apart. By the target's
// clock the last read is an hour old or an hour ahead, so the next one ends an
// unread stretch. Nothing in the history is dated after it.
func TestPostgresCopyToAnotherClock(t *testing.T) {
	ctx := context.Background()
	for _, skew := range []time.Duration{-time.Hour, time.Hour} {
		s := open(t)
		start := time.Now().Add(-time.Minute)
		for i, verbs := range [][]string{{"get"}, {"get", "list"}} {
			if o := s.Observe(ctx, readOf(granting(0, verbs...), start.Add(time.Duration(i)*time.Second))); o.Result != ReadFolded {
				t.Fatalf("read %d in the source: %+v", i, o)
			}
		}
		x, err := ExportCluster(ctx, s.path, "kind")
		if err != nil {
			t.Fatal(err)
		}
		target := skewedTarget(t, skew)
		if err := ImportCluster(ctx, target, x); err != nil {
			t.Fatal(err)
		}
		if o := openPG(t, target).Observe(ctx, readOf(granting(0, "get", "list"), time.Now())); o.Result != ReadFolded {
			t.Fatalf("clock off by %v: the first read in the target: %+v, want it folded", skew, o)
		}
		h, _ := historyAt(t, target)
		if off := h.Unbroken.At.Sub(time.Now().Add(skew)); off.Abs() > time.Minute {
			t.Errorf("clock off by %v: unbroken since %v, want the read in the target", skew, h.Unbroken)
		}
		for _, d := range []rbac.Date{h.From, h.Objects[0].Dated[0].Since, h.Objects[0].Dated[len(h.Objects[0].Dated)-1].Since} {
			if d.At.After(h.Unbroken.At) {
				t.Errorf("clock off by %v: dated %v, after the read of %v", skew, d, h.Unbroken)
			}
		}
	}
}

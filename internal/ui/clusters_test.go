package ui

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// fleetTest serves every cluster of a SQLite file. Its clusters hold
// demo/excess's get on pods, three days long, and the fixture's RBAC.
type fleetTest struct {
	f  *Fleet
	h  http.Handler
	c  *clock
	db string
}

func newFleet(t *testing.T, clusters ...string) *fleetTest {
	t.Helper()
	c := &clock{t: time.Now()}
	ft := &fleetTest{c: c, db: filepath.Join(t.TempDir(), "fleet.db")}
	for _, name := range clusters {
		ft.collect(t, name, time.Now())
		ft.publish(t, name)
	}
	ft.f = &Fleet{Config: Config{Auth: auth.None{}, Refresh: 5 * time.Minute, MaxRBACAge: 15 * time.Minute, MaxAuditLag: 15 * time.Minute,
		Now: c.now, Logf: t.Logf}, DB: ft.db, InMemory: 3}
	ft.h = ft.f.Handler()
	return ft
}

func (ft *fleetTest) open(t *testing.T) store.Writer {
	t.Helper()
	st, err := store.Open(ft.db)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// collect flushes two events of the cluster, in a log that ends at end.
func (ft *fleetTest) collect(t *testing.T, name string, end time.Time) {
	t.Helper()
	st := ft.open(t)
	defer st.Close()
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	u := use(excess, "get", "pods", "demo")
	u.Cluster, u.FirstSeen, u.LastSeen = name, end.Add(-time.Hour), end.Add(-time.Hour)
	if err := st.Flush(context.Background(), []rbac.Usage{u}, rbactest.Heard(rbac.Window{Cluster: name, Start: end.Add(-72 * time.Hour), End: end,
		EventsSeen: 2, EventsCounted: 2, Sources: []string{"audit.log"}}), rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
}

// publish stores the fixture's RBAC of the cluster, read just now.
func (ft *fleetTest) publish(t *testing.T, name string) {
	t.Helper()
	ft.publishRBAC(t, name, snapshotYAML)
}

// publishRBAC stores the RBAC as if the cluster had always had it: with the
// history it replaces, what is new in it would read Unobservable.
func (ft *fleetTest) publishRBAC(t *testing.T, name, yaml string) {
	t.Helper()
	ft.exec(t, `DELETE FROM history WHERE cluster = ?`, name)
	snap, err := rbactest.ParseSnapshot([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	st := ft.open(t)
	defer st.Close()
	if o := st.Observe(context.Background(), store.RBACRead{Snapshot: store.Snapshot{Cluster: name, RBAC: snap, Workloads: rbac.Workloads{Read: true}},
		ClusterUID: "uid-" + name, Began: time.Now(), Publish: true}); o.Snapshot != nil {
		t.Fatal(o.Snapshot)
	}
}

// pass lets d go by for the server and for the ages in the database.
func (ft *fleetTest) pass(t *testing.T, d time.Duration) {
	t.Helper()
	ft.c.add(d)
	ft.exec(t, `UPDATE snapshots SET checked_at = checked_at - ?`, d.Nanoseconds())
	ft.exec(t, `UPDATE history SET checked_at = checked_at - ?1, from_at = from_at - ?1, unbroken_at = unbroken_at - ?1`, d.Nanoseconds())
}

func (ft *fleetTest) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+ft.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// view asks for a cluster's view once, and waits for any read it started.
func (ft *fleetTest) view(t *testing.T, name string) (View, string) {
	t.Helper()
	w := get(ft.h, "/api/v1/view?cluster="+name)
	ft.wait()
	if w.Code != http.StatusOK {
		t.Fatalf("view of %s: %d %s", name, w.Code, w.Body)
	}
	var v View
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v, w.Header().Get("ETag")
}

func (ft *fleetTest) wait() {
	ft.f.bg.Wait()
	ft.f.mu.Lock()
	open := slices.Clone(ft.f.open)
	ft.f.mu.Unlock()
	for _, c := range open {
		c.bg.Wait()
	}
}

// list asks for the clusters once, and waits for any count it started.
func (ft *fleetTest) list(t *testing.T) map[string]Cluster {
	t.Helper()
	out, _ := ft.listing(t)
	return out
}

func (ft *fleetTest) listing(t *testing.T) (map[string]Cluster, bool) {
	t.Helper()
	w := get(ft.h, "/api/v1/clusters")
	ft.wait()
	var l struct {
		Clusters []Cluster
		All      bool
		Counting bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil || w.Code != http.StatusOK || !l.All || l.Clusters == nil {
		t.Fatalf("clusters: %d %s (%v)", w.Code, w.Body, err)
	}
	out := map[string]Cluster{}
	for _, c := range l.Clusters {
		out[c.Name] = c
	}
	return out, l.Counting
}

func (ft *fleetTest) except(t *testing.T, name, body string) rbac.Exception {
	t.Helper()
	w := send(ft.h, "POST", "/api/v1/exceptions?cluster="+name, body)
	var e rbac.Exception
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("POST to %s: %d %s", name, w.Code, w.Body)
	}
	return e
}

// ?cluster= is required when the UI serves every cluster, and an unknown one
// is not found. A UI of one cluster needs none, and refuses another's name.
func TestClusterParameter(t *testing.T) {
	ft := newFleet(t, "a", "b")
	one, _ := newServer(auth.None{}, static(inputsWith(3)))
	paths := []string{"/api/v1/view?", "/api/v1/plan?subject=ServiceAccount:demo/excess&", "/api/v1/exceptions?"}
	for _, c := range []struct {
		h       http.Handler
		query   string
		code    int
		message string
	}{
		{ft.h, "", http.StatusBadRequest, "cluster is required"},
		{ft.h, "cluster=", http.StatusBadRequest, "cluster is required"},
		{ft.h, "cluster=c", http.StatusNotFound, `no cluster \"c\"`},
		{one.Handler(), "cluster=a", http.StatusNotFound, `no cluster \"a\"`},
	} {
		for _, path := range paths {
			if w := get(c.h, path+c.query); w.Code != c.code || !strings.Contains(w.Body.String(), c.message) {
				t.Errorf("GET %s%s: %d %s, want %d with %q", path, c.query, w.Code, w.Body, c.code, c.message)
			}
		}
		for _, method := range []string{"POST", "DELETE"} {
			if w := send(c.h, method, "/api/v1/exceptions?id=X&"+c.query, allExcess); w.Code != c.code {
				t.Errorf("%s exceptions?%s: %d %s, want %d", method, c.query, w.Code, w.Body, c.code)
			}
		}
	}
	for _, query := range []string{"", "cluster=kind"} {
		if w := get(one.Handler(), "/api/v1/view?"+query); w.Code != http.StatusOK {
			t.Errorf("one cluster, ?%s: %d %s", query, w.Code, w.Body)
		}
	}
	if _, tag := ft.view(t, "a"); tag == "" {
		t.Error("no view of a")
	}
	if n := len(ft.f.open); n != 1 {
		t.Errorf("%d clusters in memory after requests that named none or an unknown one, and one for a", n)
	}
}

// Each cluster's view is derived from its own rows and stored RBAC, with its
// workloads, and its plan too.
func TestFleetServesEachClusterFromTheStore(t *testing.T) {
	ft := newFleet(t, "a", "b")
	ft.exec(t, `UPDATE usage SET verb = 'delete' WHERE cluster = 'b'`)
	for name, want := range map[string]string{"a": "delete:Unused get:Used", "b": "delete:Used get:Unused"} {
		v, _ := ft.view(t, name)
		got := excessVerdicts(v)
		if s := "delete:" + got["delete"] + " get:" + got["get"]; s != want || v.Report.Window.Cluster != name || v.Held != nil || !v.WorkloadsRead {
			t.Errorf("%s: %s, want %s (window of %q, held %v)", name, s, want, v.Report.Window.Cluster, v.Held)
		}
		if w := get(ft.h, "/api/v1/plan?subject=ServiceAccount:demo/excess&cluster="+name); w.Code != http.StatusOK {
			t.Errorf("plan of %s: %d %s", name, w.Code, w.Body)
		}
	}
}

// An exception written for one cluster is absent from another, and makes
// only its own views stale.
func TestExceptionStaysInItsCluster(t *testing.T) {
	ft := newFleet(t, "a", "b")
	_, tagA := ft.view(t, "a")
	_, tagB := ft.view(t, "b")
	b := ft.f.open[1].cur
	e := ft.except(t, "a", deletePods)
	if e.Cluster != "a" {
		t.Errorf("written for cluster %q", e.Cluster)
	}
	v, tag := ft.view(t, "a")
	if got := excessVerdicts(v)["delete"]; !strings.HasPrefix(got, "Excepted") || tag == tagA {
		t.Errorf("a after its exception: delete is %q, tag %s from %s", got, tag, tagA)
	}
	v, tag = ft.view(t, "b")
	if got := excessVerdicts(v)["delete"]; got != "Unused" || tag != tagB || len(v.Report.Exceptions) != 0 {
		t.Errorf("b after a's exception: delete is %q, tag %s from %s, exceptions %v", got, tag, tagB, v.Report.Exceptions)
	}
	if ft.f.open[1].cur != b {
		t.Error("a's exception made b read its inputs again")
	}
	ft.f.open = nil
	if v, _ = ft.view(t, "b"); excessVerdicts(v)["delete"] != "Unused" || len(v.Report.Exceptions) != 0 {
		t.Errorf("b, read anew after a's exception: verdicts %v, exceptions %v", excessVerdicts(v), v.Report.Exceptions)
	}
	if w := send(ft.h, "DELETE", "/api/v1/exceptions/"+e.ID+"?cluster=b", ""); w.Code != http.StatusNotFound {
		t.Errorf("DELETE of a's exception through b: %d %s", w.Code, w.Body)
	}
	if w := send(ft.h, "DELETE", "/api/v1/exceptions/"+e.ID+"?cluster=a", ""); w.Code != http.StatusNoContent {
		t.Errorf("DELETE through a: %d %s", w.Code, w.Body)
	}
}

// Three clusters stay in memory: a fourth drops the one asked for least
// recently, and the next request for that one reads it again.
func TestLeastRecentClusterIsDropped(t *testing.T) {
	ft := newFleet(t, "a", "b", "c", "d")
	for _, name := range []string{"a", "b", "c", "a", "d"} {
		ft.view(t, name)
	}
	var open []string
	for _, c := range ft.f.open {
		open = append(open, c.Cluster)
	}
	if got := strings.Join(open, " "); got != "c a d" {
		t.Errorf("in memory: %s, want c a d", got)
	}
	// Only a cluster read again shows what was collected meanwhile.
	for _, name := range []string{"a", "b"} {
		ft.collect(t, name, time.Now())
	}
	if v, _ := ft.view(t, "a"); v.Report.Window.EventsSeen != 2 {
		t.Errorf("a, still in memory, was read again: %d events", v.Report.Window.EventsSeen)
	}
	if v, _ := ft.view(t, "b"); v.Report.Window.EventsSeen != 4 {
		t.Errorf("b, dropped, was not read again: %d events", v.Report.Window.EventsSeen)
	}
}

// A write that ends after its cluster was dropped from memory still makes
// the views derived since stale.
func TestExceptionWrittenWhileItsClusterIsDropped(t *testing.T) {
	ft := newFleet(t, "a", "b")
	ft.f.InMemory = 1
	ft.view(t, "a")
	dropped := ft.f.open[0]
	ft.view(t, "b")
	ft.view(t, "a")
	if w := send(dropped.api, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusUnauthorized {
		t.Fatalf("a write around the sign-in: %d", w.Code)
	}
	if w := send(auth.None{}.Handler(dropped.api), "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusCreated {
		t.Fatalf("POST: %d %s", w.Code, w.Body)
	}
	if v, _ := ft.view(t, "a"); !strings.HasPrefix(excessVerdicts(v)["delete"], "Excepted") {
		t.Errorf("the exception is missing from the view: %v", excessVerdicts(v))
	}
}

// A cluster whose stored RBAC is too old, or whose log lags behind it, gives
// a view that proposes nothing and keeps Excepted, and no plan. The list
// says the same as the view.
func TestHeldClusters(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(t *testing.T, ft *fleetTest)
		why  string
	}{
		{"stale snapshot", func(t *testing.T, ft *fleetTest) { ft.pass(t, 16*time.Minute) }, "its collector has stored none since"},
		{"snapshot from the future", func(t *testing.T, ft *fleetTest) { ft.pass(t, -10*time.Minute) }, "after the database's own time"},
		{"lagging log", func(t *testing.T, ft *fleetTest) {
			ft.exec(t, `UPDATE windows SET start_at = start_at - ?1, end_at = end_at - ?1`, (2 * time.Hour).Nanoseconds())
		}, "2h before RBAC was read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ft := newFleet(t, "a")
			ft.except(t, "a", strings.Replace(deletePods, `"delete"`, `"list"`, 1))
			if held := ft.list(t)["a"].Held; held != nil {
				t.Fatalf("held before: %v", held)
			}
			c.make(t, ft)
			ft.f.open = nil
			v, _ := ft.view(t, "a")
			got := excessVerdicts(v)
			if !strings.HasPrefix(got["delete"], "Unobservable") || got["get"] != "Used" || !strings.HasPrefix(got["list"], "Excepted") {
				t.Errorf("verdicts %v", got)
			}
			if v.Held == nil || len(v.Held.Reasons) != 1 || !strings.Contains(v.Held.Reasons[0], c.why) {
				t.Fatalf("held %+v, want one reason with %q", v.Held, c.why)
			}
			if w := get(ft.h, "/api/v1/plan?cluster=a&subject=ServiceAccount:demo/excess"); w.Code != http.StatusConflict {
				t.Errorf("plan: %d %s", w.Code, w.Body)
			}
			if held := ft.list(t)["a"].Held; held == nil || !slices.Equal(held.Reasons, v.Held.Reasons) {
				t.Errorf("the list says %+v, the view %+v", held, v.Held)
			}
		})
	}
}

// RBAC that passes its limit while its view is cached is read again before
// anything is held, and a held view recovers once the collector stores RBAC.
func TestStoredRBACPassesItsLimitInMemory(t *testing.T) {
	ft := newFleet(t, "a")
	ft.pass(t, 13*time.Minute)
	if v, _ := ft.view(t, "a"); v.Held != nil {
		t.Fatalf("held at 13m of 15m: %v", v.Held.Reasons)
	}
	// 3 minutes later the refresh, due after 5, has not run yet.
	ft.publish(t, "a")
	ft.c.add(3 * time.Minute)
	if v, _ := ft.view(t, "a"); v.Held != nil {
		t.Errorf("held though the collector stored RBAC meanwhile: %v", v.Held.Reasons)
	}
	ft.pass(t, 16*time.Minute)
	v, _ := ft.view(t, "a")
	if v.Held == nil {
		t.Fatal("not held at 16m")
	}
	ft.publish(t, "a")
	ft.c.add(retry)
	if v, _ := ft.view(t, "a"); v.Held != nil || excessVerdicts(v)["delete"] != "Unused" {
		t.Errorf("still held %s after the collector stored RBAC: %+v", retry, v.Held)
	}
}

// A cluster with no stored RBAC has no view, and both the answer and the
// list say why.
func TestClusterWithoutStoredRBAC(t *testing.T) {
	ft := newFleet(t, "a")
	ft.collect(t, "b", time.Now())
	w := get(ft.h, "/api/v1/view?cluster=b")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "--publish-snapshot") {
		t.Errorf("view: %d %s", w.Code, w.Body)
	}
	b := ft.list(t)["b"]
	if b.Held == nil || !strings.Contains(b.Held.Reasons[0], "--publish-snapshot") || b.RBACAge != nil || b.AuditLag != nil || !b.RBACCheckedAt.IsZero() {
		t.Errorf("listed as %+v, held %+v", b, b.Held)
	}
	ft.publish(t, "b")
	ft.c.add(retry)
	if v, _ := ft.view(t, "b"); v.Held != nil {
		t.Errorf("held after its collector stored RBAC: %v", v.Held)
	}
}

// The list carries each cluster's log and both ages.
func TestClusterList(t *testing.T) {
	ft := newFleet(t, "a", "b")
	ft.exec(t, `UPDATE windows SET end_at = end_at - ? WHERE cluster = 'b'`, (2 * time.Hour).Nanoseconds())
	ft.exec(t, `UPDATE snapshots SET checked_at = checked_at - ? WHERE cluster = 'b'`, time.Hour.Nanoseconds())
	got := ft.list(t)
	b := got["b"]
	if len(got) != 2 || b.RBACAge == nil || *b.RBACAge < 3600 || *b.RBACAge > 3660 || b.AuditLag == nil || *b.AuditLag < 3540 || *b.AuditLag > 3660 {
		t.Fatalf("clusters %+v", got)
	}
	if !slices.Equal(b.Sources, []string{"audit.log"}) || b.Start.IsZero() || b.End.IsZero() || b.Held == nil || len(b.Held.Reasons) != 2 || got["a"].Held != nil {
		t.Errorf("a %+v, b %+v held %+v", got["a"], b, b.Held)
	}
}

// The list and the view tell where a log came from without the path of its
// file, which is of the collector's host. Nor does a part of the log that could
// not be read tell it, in the error of the read.
func TestAnswersLeaveOutPathsOfLogs(t *testing.T) {
	stored := []string{"eks:us-west-2//aws/eks/demo/cluster", "file:/var/log/kubernetes/audit/audit.log", "file:audit.log", "webhook"}
	want := []string{"eks:us-west-2//aws/eks/demo/cluster", "file:audit.log", "file:audit.log", "webhook"}
	check := func(what string, h http.Handler, path string, sources func(body []byte) []string) {
		t.Helper()
		w := get(h, path)
		if got := sources(w.Body.Bytes()); w.Code != http.StatusOK || !slices.Equal(got, want) || strings.Contains(w.Body.String(), "/var/log") {
			t.Errorf("%s, GET %s: %d, sources %q, want %q and no path", what, path, w.Code, got, want)
		}
	}
	listed := func(body []byte) []string {
		var l clusterList
		if err := json.Unmarshal(body, &l); err != nil || len(l.Clusters) != 1 {
			t.Fatalf("clusters: %s (%v)", body, err)
		}
		return l.Clusters[0].Sources
	}
	viewed := func(body []byte) []string {
		var v View
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatal(err)
		}
		return v.Report.Window.Sources
	}

	// as the file source records a backup on a bad disk
	lost := func(dir string) string {
		return "audit-2026-12-14T09-10-00.000.log.gz cannot be read after offset 4096 (read " + dir + "audit-2026-12-14T09-10-00.000.log.gz: input/output error); the rest of its lines were not read"
	}
	unread := func(h http.Handler, path string) {
		t.Helper()
		var v View
		if err := json.Unmarshal(get(h, path).Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if g := v.Report.Window.Gaps; len(g) != 1 || g[0].Msg != lost("") {
			t.Errorf("GET %s: gaps %+v, want %q", path, g, lost(""))
		}
		if said := strings.Join(v.DataLoss, "\n"); !strings.Contains(said, lost("")) {
			t.Errorf("GET %s: data loss %q, want it to name the file", path, said)
		}
	}
	gaps := func(from, to time.Time) []rbac.Gap {
		return []rbac.Gap{{From: from, To: to, Msg: lost("/var/log/kubernetes/audit/")}}
	}

	in := inputsWith(3)
	in.Window.Sources = slices.Clone(stored)
	in.Window.Gaps = gaps(t0.Add(-30*time.Minute), t0.Add(-20*time.Minute))
	one, _ := newServer(auth.None{}, static(in))
	check("one cluster", one.Handler(), "/api/v1/clusters", listed)
	check("one cluster", one.Handler(), "/api/v1/view", viewed)
	check("one cluster", one.Handler(), "/api/v1/view?idle=3d", viewed)
	unread(one.Handler(), "/api/v1/view")
	if !slices.Equal(in.Window.Sources, stored) || in.Window.Gaps[0].Msg != lost("/var/log/kubernetes/audit/") {
		t.Errorf("the inputs' own window became %q, %+v", in.Window.Sources, in.Window.Gaps)
	}

	ft := newFleet(t, "a")
	raw, _ := json.Marshal(stored)
	rawGaps, _ := json.Marshal(gaps(time.Now().Add(-time.Minute), time.Now()))
	ft.exec(t, `UPDATE windows SET sources = ?, gaps = ?`, string(raw), string(rawGaps))
	check("every cluster", ft.h, "/api/v1/clusters", listed)
	check("every cluster", ft.h, "/api/v1/view?cluster=a", viewed)
	unread(ft.h, "/api/v1/view?cluster=a")
	ft.wait()

	nothing := newFleet(t, "a")
	nothing.exec(t, `UPDATE windows SET sources = ?, gaps = ?, events_counted = 0`, string(raw), string(rawGaps))
	check("no request counted", nothing.h, "/api/v1/view?cluster=a", viewed)
	nothing.wait()
}

// Of two logs, one in a directory below the other's, no part of a path is left,
// and a log in the root or the working directory takes nothing out.
func TestWindowWithoutPaths(t *testing.T) {
	for _, tc := range []struct {
		sources   []string
		msg, want string
	}{
		{[]string{"file:/var/log/audit.log", "file:/var/log/k8s/audit.log"}, "(read /var/log/k8s/audit-1.log.gz: bad), (read /var/log/audit-1.log.gz: bad)", "(read audit-1.log.gz: bad), (read audit-1.log.gz: bad)"},
		{[]string{"file:logs/audit.log"}, "read logs/audit-1.log.gz: bad", "read audit-1.log.gz: bad"},
		{[]string{"file:/audit.log", "file:audit.log", "webhook"}, "lost 1/2 of ../x and /y", "lost 1/2 of ../x and /y"},
	} {
		w := WindowWithoutPaths(rbac.Window{Sources: tc.sources, Gaps: []rbac.Gap{{Msg: tc.msg}}})
		if got := w.Gaps[0].Msg; got != tc.want {
			t.Errorf("%q: %q, want %q", tc.sources, got, tc.want)
		}
	}
}

// Before the collector has created the database there is no cluster to list,
// and none to ask for. A database that cannot be read is a failure.
func TestFleetWithoutADatabase(t *testing.T) {
	ft := newFleet(t)
	if got := ft.list(t); len(got) != 0 {
		t.Errorf("clusters %v", got)
	}
	if w := get(ft.h, "/api/v1/view?cluster=a"); w.Code != http.StatusNotFound {
		t.Errorf("view: %d %s", w.Code, w.Body)
	}
	t.Setenv("PGPASSWORD", "x")
	ft.f.DB = "postgres://u@127.0.0.1:1/db?sslmode=disable"
	for _, path := range []string{"/api/v1/clusters", "/api/v1/view?cluster=a"} {
		w := get(ft.h, path)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "the database refused the connection") {
			t.Errorf("%s with the database down: %d %s", path, w.Code, w.Body)
		}
	}
}

// A cluster in memory keeps its view while the database is down, and says so.
func TestFleetKeepsTheViewWhenTheDatabaseFails(t *testing.T) {
	ft := newFleet(t, "a")
	ft.view(t, "a")
	ft.f.DB = filepath.Join(t.TempDir(), "gone.db")
	ft.c.add(5 * time.Minute)
	ft.view(t, "a")
	if v, _ := ft.view(t, "a"); v.Held != nil || !strings.Contains(strings.Join(v.Report.Warnings, " "), "Could not read the collector's database") {
		t.Errorf("held %v, warnings %v", v.Held, v.Report.Warnings)
	}
	ft.c.add(11 * time.Minute)
	if v, _ := ft.view(t, "a"); v.Held == nil || !strings.Contains(v.Held.Reasons[0], "reads have failed since") {
		t.Errorf("16m after RBAC was read: held %+v", v.Held)
	}
}

// A UI of one cluster lists it alone. RBAC from a file has no age.
func TestOneClusterListsItself(t *testing.T) {
	r := newRBACServer(t)
	r.c.add(72 * time.Hour)
	type answer struct {
		Clusters []Cluster
		All      bool
	}
	ask := func() (a answer) {
		t.Helper()
		w := get(r.h, "/api/v1/clusters")
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != http.StatusOK || a.All || len(a.Clusters) != 1 || a.Clusters[0].Name != "kind" {
			t.Fatalf("%d %s (%v)", w.Code, w.Body, err)
		}
		return a
	}
	r.s.MaxAuditLag = 15 * time.Minute
	if c := ask().Clusters[0]; c.RBACAge == nil || *c.RBACAge != 0 || c.AuditLag == nil || *c.AuditLag != 0 || c.Held != nil || !c.End.Equal(t0.Add(72*time.Hour)) {
		t.Errorf("%+v", c)
	}
	r.c.add(time.Hour)
	if c := ask().Clusters[0]; c.Held == nil || *c.AuditLag != 3600 {
		t.Errorf("an hour after the log's end: %+v", c)
	}
	r.s.MaxRBACAge, r.s.MaxAuditLag = 0, 0
	if c := ask().Clusters[0]; c.RBACAge != nil || c.AuditLag != nil || !c.RBACCheckedAt.IsZero() || c.Held != nil {
		t.Errorf("from a file: %+v", c)
	}
}

// The page of every cluster is marked, so it knows before its first request;
// the page of one cluster is the file as it is.
func TestPageKnowsItServesEveryCluster(t *testing.T) {
	ft := newFleet(t)
	one, _ := newServer(auth.None{}, static(inputsWith(3)))
	file, err := web.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	body := func(h http.Handler) string { b, _ := io.ReadAll(get(h, "/").Body); return string(b) }
	if got := body(one.Handler()); got != string(file) {
		t.Error("the page of one cluster is not index.html as it is")
	}
	if got := body(ft.h); got != strings.Replace(string(file), "<html ", "<html data-all-clusters ", 1) || got == string(file) {
		t.Errorf("the page of every cluster: %s", got[:min(200, len(got))])
	}
}

// Requests for more clusters than fit, at once, each get their own cluster's view.
func TestClustersAtOnce(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e"}
	ft := newFleet(t, names...)
	errs := make(chan error, 40)
	for i := range cap(errs) {
		go func() {
			name := names[i%len(names)]
			w := get(ft.h, "/api/v1/view?cluster="+name)
			var v View
			err := json.Unmarshal(w.Body.Bytes(), &v)
			if err == nil && v.Report.Window.Cluster != name {
				err = fmt.Errorf("asked for %s, got %q: %d %s", name, v.Report.Window.Cluster, w.Code, w.Body)
			}
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := len(ft.f.open); n != 3 {
		t.Errorf("%d clusters in memory", n)
	}
}

// A cluster has stopped reporting when neither half of its data has moved for
// an hour, or for MaxRBACAge when that is longer. It is then held as well.
func TestStoppedReporting(t *testing.T) {
	const m, h = time.Minute, time.Hour
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name            string
		rbac, log, most time.Duration
		stopped         time.Duration // how long ago, 0 for not
	}{
		{"both old", 3 * h, 5 * h, 15 * m, 3 * h},
		{"both old, the log moved last", 5 * h, 3 * h, 15 * m, 3 * h},
		{"only the RBAC is old", 3 * h, m, 15 * m, 0},
		{"only the log is old", m, 3 * h, 15 * m, 0},
		{"at the hour", h, h, 15 * m, h},
		{"held for less than an hour", 59 * m, 59 * m, 15 * m, 0},
		{"a short limit does not make a stopped collector", 5 * m, 5 * m, m, 0},
		{"a long limit: not held, so not stopped", 5 * h, 5 * h, 24 * h, 0},
		{"past a long limit", 25 * h, 26 * h, 24 * h, 25 * h},
		{"RBAC dated after the database's time", -m, 5 * h, 15 * m, 0},
		{"a log that ends after the database's time", 3 * h, -m, 15 * m, 0},
	} {
		cfg := Config{MaxRBACAge: c.most, MaxAuditLag: 1000 * h}
		i := store.ClusterInfo{RBACCheckedAt: now.Add(-c.rbac), RBACAge: c.rbac, End: now.Add(-c.log)}
		var want time.Time
		if c.stopped > 0 {
			want = now.Add(-c.stopped)
		}
		if got := cfg.stoppedAt(i); !got.Equal(want) {
			t.Errorf("%s: %s, want %s", c.name, got, want)
		}
		if c.stopped > 0 && !cfg.staleSince(now.Add(-c.rbac), now) {
			t.Errorf("%s: stopped and not held", c.name)
		}
	}
	if got := (&Config{MaxRBACAge: h}).stoppedAt(store.ClusterInfo{End: now.Add(-99 * h)}); !got.IsZero() {
		t.Errorf("without stored RBAC: %s", got)
	}

	ft := newFleet(t, "a", "b")
	ft.pass(t, 2*h)
	ft.exec(t, `UPDATE windows SET end_at = end_at - ? WHERE cluster = 'a'`, (3 * h).Nanoseconds())
	list := ft.list(t)
	if a := list["a"]; a.Held == nil || !a.StoppedAt.Equal(a.RBACCheckedAt) || *a.RBACAge < 7200 {
		t.Errorf("a: %+v", a)
	}
	if b := list["b"]; b.Held == nil || !b.StoppedAt.IsZero() {
		t.Errorf("b, whose log still arrives: %+v", b)
	}
}

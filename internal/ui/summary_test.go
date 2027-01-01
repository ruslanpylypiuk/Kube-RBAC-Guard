package ui

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// madeUp is a cluster drawn from rnd: accounts, users and groups, system ones
// among them, in bindings of their own and of Kubernetes, some used, some
// lately, some excepted, and accounts that several workloads share.
func madeUp(rnd *rand.Rand) Inputs {
	in := Inputs{Cluster: "kind", At: t0, Workloads: rbac.Workloads{Read: true},
		Window: rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0.Add(-time.Duration(1+rnd.Intn(20)) * 24 * time.Hour), End: t0, EventsSeen: 9, EventsCounted: 9})}
	account := func(ns, name string) rbac.Subject {
		return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ns, Name: name}
	}
	subjects := []rbac.Subject{account("demo", "a"), account("demo", "b"), account("ci", "a"), account("kube-system", "dns"), account("kube-system", "helm"),
		{Kind: rbac.KindUser, Name: "alice"}, {Kind: rbac.KindUser, Name: "system:kube-scheduler"}, {Kind: rbac.KindUser, Name: "system:something"},
		{Kind: rbac.KindGroup, Name: "admins"}, {Kind: rbac.KindGroup, Name: "system:authenticated"}, {Kind: rbac.KindGroup, Name: "system:monitoring"}}
	some := func(list ...string) (out []string) {
		for out == nil {
			for _, v := range list {
				if rnd.Intn(3) == 0 {
					out = append(out, v)
				}
			}
		}
		return out
	}
	for i := range 6 + rnd.Intn(8) {
		name := fmt.Sprint("r", i)
		role, binding := metav1.ObjectMeta{Name: name}, metav1.ObjectMeta{Name: name}
		managed := map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true"}
		switch rnd.Intn(9) {
		case 0:
			role.Annotations = managed
		case 1, 2:
			role.Annotations, binding.Annotations = managed, managed
		case 3:
			binding.Annotations = managed
		}
		rules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: some("pods", "secrets", "pods/exec", "nodes", "configmaps"), Verbs: some("get", "list", "create", "patch", "delete")}}
		if rnd.Intn(4) == 0 {
			rules = append(rules, rbacv1.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: some("*", "get", "bind")})
		}
		in.Snapshot.ClusterRoles = append(in.Snapshot.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: role, Rules: rules})
		b := rbacv1.ClusterRoleBinding{ObjectMeta: binding, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}}
		for _, at := range rnd.Perm(len(subjects))[:1+rnd.Intn(3)] {
			s := subjects[at]
			b.Subjects = append(b.Subjects, rbacv1.Subject{Kind: string(s.Kind), Namespace: s.Namespace, Name: s.Name})
			for _, r := range rules[0].Resources {
				if s.Kind != rbac.KindGroup && rnd.Intn(2) == 0 {
					u := use(s, rules[0].Verbs[0], strings.TrimSuffix(r, "/exec"), "demo")
					u.LastSeen = t0.Add(-time.Duration(rnd.Intn(15*24)) * time.Hour)
					in.Usage = append(in.Usage, u)
				}
			}
			if rnd.Intn(6) == 0 {
				in.Exceptions = append(in.Exceptions, rbac.Exception{ID: name, Cluster: "kind", Target: rbac.Target{Subject: s,
					Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: name}, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: name},
					Scope: rbac.BindingScope()}})
			}
		}
		in.Snapshot.ClusterRoleBindings = append(in.Snapshot.ClusterRoleBindings, b)
	}
	in.Snapshot = rbactest.Dated(in.Snapshot)
	for _, s := range append(subjects[:5:5], account("demo", "bare")) {
		for i := range rnd.Intn(3) {
			l := rbac.Workload{Namespace: s.Namespace, Kind: "Deployment", Name: fmt.Sprint(s.Name, i), ServiceAccount: s.Name, Pods: []string{"p"}}
			if rnd.Intn(8) == 0 {
				l.Kind, l.Schedule, l.Suspended, l.Pods = "CronJob", "@daily", true, nil
			}
			in.Workloads.Items = append(in.Workloads.Items, l)
		}
	}
	return in
}

// A summary has the numbers the page shows when it opens on the cluster: those
// in its header and the share its rings add up to, with system identities
// hidden and an account that several workloads share counted once.
func TestSummaryEqualsThePagesCounts(t *testing.T) {
	views := []View{candidatesView(t), risksView(t)}
	rnd := rand.New(rand.NewSource(615))
	for i := range 60 {
		var held *Held
		if i%4 == 0 {
			held = &Held{RBACReadAt: t0, Reasons: []string{"RBAC is old"}}
		}
		in := madeUp(rnd)
		views = append(views, in.view(idlePresets[defaultIdle(in.Window)], held))
	}
	var page []struct {
		Removals
		Dangerous, Critical    int
		Excepted               int
		Held                   bool
		Shared, System, Broad  int
		SystemUnused, SysRisks int
		HalfManaged            int
	}
	runModel(t, views, `out(view.map(v => {
  const m = M.buildModel(v, v.defaultIdle), shown = m.nodes.filter(n => !n.system), d = M.dangerLists(m, true);
  const sum = key => shown.filter(n => n.lead).reduce((n, x) => n + x.stats[key], 0);
  return { unused: sum('unused'), total: sum('total'), candidates: M.rankCandidates(m.nodes).filter(n => !n.system).length,
    dangerous: d.n, critical: [...d.remove, ...d.narrow, ...d.review].filter(r => r.level === 'Critical').length, excepted: d.kept.length, held: !!m.held,
    halfManaged: shown.filter(n => n.lead && n.stats.unused && M.bindingsOf(n.subject).some(b => b.managed && b.managed.binding && !b.managed.role)).length,
    shared: shown.filter(n => n.siblings && n.stats.unused).length, systemUnused: m.nodes.filter(n => n.system && n.stats.unused).length,
    sysRisks: d.hidden, broad: d.remove.filter(r => r.everyone).length };
}));`, &page)
	var weeks, held, shared, system, hidden, broad, critical, excepted, halfManaged int
	for i, v := range views {
		for _, s := range v.Report.Subjects {
			if ours := s.Subject.Namespace == "kube-system" || strings.HasPrefix(s.Subject.Name, "system:"); s.System != ours {
				t.Errorf("view %d: %s is marked system: %t", i, s.Subject, s.System)
			}
		}
		got, want := v.summary(), page[i]
		if got.Dangerous != want.Dangerous || got.Critical != want.Critical || got.Excepted != want.Excepted {
			t.Errorf("view %d: %d dangerous, %d critical, %d excepted, the page shows %d, %d and %d", i, got.Dangerous, got.Critical, got.Excepted, want.Dangerous, want.Critical, want.Excepted)
		}
		switch {
		case want.Held:
			held++
			if got.Removals != nil || want.Unused != 0 || want.Candidates != 0 {
				t.Errorf("held view %d: removals %+v, the page shows %+v", i, got.Removals, want.Removals)
			}
		case got.Removals == nil || *got.Removals != want.Removals:
			t.Errorf("view %d: removals %+v, the page shows %+v", i, got.Removals, want.Removals)
		}
		if got.Idle == week {
			weeks++
		}
		shared += want.Shared
		system += want.SystemUnused
		hidden += want.SysRisks
		broad += want.Broad
		critical += want.Critical
		excepted += want.Excepted
		halfManaged += want.HalfManaged
	}
	// the made-up clusters hold every case the two could tell apart
	if weeks == 0 || weeks == len(views) || held == 0 || shared == 0 || system == 0 || hidden == 0 || broad == 0 || critical == 0 || excepted == 0 || halfManaged == 0 {
		t.Errorf("%d of %d at a week, %d held, %d shared accounts, %d system candidates, %d hidden dangers, %d held by everyone, %d critical, %d excepted, %d candidates through a managed binding",
			weeks, len(views), held, shared, system, hidden, broad, critical, excepted, halfManaged)
	}
}

// summaries asks for the list until nothing is left to count.
func (ft *fleetTest) summaries(t *testing.T) map[string]Cluster {
	t.Helper()
	for range 5 {
		if list, counting := ft.listing(t); !counting {
			return list
		}
	}
	t.Fatal("the summaries are never up to date")
	return nil
}

func removals(c Cluster) string {
	if c.Summary == nil || c.Summary.Removals == nil {
		return "none"
	}
	r := c.Summary.Removals
	return fmt.Sprintf("%d of %d, %d", r.Unused, r.Total, r.Candidates)
}

// The first list starts the count and does not wait for it. The clusters are
// counted one at a time, take no place in memory, and keep their summaries
// while the ones in memory change. Each has the numbers of its view.
func TestSummariesAreCountedInTheBackground(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e"}
	ft := newFleet(t, names...)
	ft.f.InMemory = 1
	ft.exec(t, `DELETE FROM usage WHERE cluster = 'b'`)
	var reading, most atomic.Int32
	ft.f.Now = func() time.Time {
		n := reading.Add(1)
		defer reading.Add(-1)
		if n > most.Load() {
			most.Store(n)
		}
		time.Sleep(2 * time.Millisecond)
		return ft.c.now()
	}
	first, counting := ft.listing(t)
	if !counting || first["a"].Summary != nil {
		t.Errorf("the first list: counting %v, a's summary %+v", counting, first["a"].Summary)
	}
	if most.Load() != 1 {
		t.Errorf("%d clusters were counted at once", most.Load())
	}
	list, counting := ft.listing(t)
	if counting || len(ft.f.open) != 0 {
		t.Errorf("still counting %v, %d clusters in memory after the count", counting, len(ft.f.open))
	}
	for _, name := range names {
		want := "2 of 3, 1"
		if name == "b" {
			want = "3 of 3, 1"
		}
		if got := removals(list[name]); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
		v, _ := ft.view(t, name)
		if s := v.summary(); *s.Removals != *list[name].Summary.Removals || s.Dangerous != list[name].Summary.Dangerous {
			t.Errorf("%s: listed %+v, its view counts %+v", name, list[name].Summary, s)
		}
	}
	list, _ = ft.listing(t)
	for _, name := range names {
		if list[name].Summary == nil {
			t.Errorf("%s lost its summary with its place in memory", name)
		}
	}
	if len(ft.f.open) != 1 || ft.f.open[0].Cluster != "e" {
		t.Errorf("a count changed what is in memory: %d clusters", len(ft.f.open))
	}
}

// lateReader is a store in which something happens just before a cluster's
// RBAC is read.
type lateReader struct {
	store.Reader
	before func()
}

func (r lateReader) Snapshot(ctx context.Context, cluster string) (store.StoredSnapshot, bool, error) {
	r.before()
	return r.Reader.Snapshot(ctx, cluster)
}

// demo/excess is granted list secrets and uses it while the summary's inputs
// are read, and the collector has stored both by the time RBAC is. The
// summary does not count the grant as unused.
func TestSummarySeesWhatIsUsedWhileRBACIsRead(t *testing.T) {
	ft := newFleet(t, "a")
	reads := 0
	openReader = func(path string, opts ...store.Option) (store.Reader, error) {
		r, err := store.OpenReadOnly(path, opts...)
		return lateReader{r, func() {
			reads++
			ft.publishRBAC(t, "a", strings.Replace(snapshotYAML, "[pods]", "[pods, secrets]", 1))
			st := ft.open(t)
			defer st.Close()
			now := time.Now()
			u := use(rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}, "list", "secrets", "demo")
			u.Cluster, u.FirstSeen, u.LastSeen = "a", now, now
			if err := st.Flush(t.Context(), []rbac.Usage{u}, rbactest.Heard(rbac.Window{Cluster: "a", Start: now, End: now, EventsSeen: 1, EventsCounted: 1}),
				rbac.Cursor{Source: "a"}); err != nil {
				t.Error(err)
			}
		}}, err
	}
	t.Cleanup(func() { openReader = store.OpenReadOnly })
	// of get, list and delete on pods and secrets, get pods and list secrets are used
	if got := removals(ft.summaries(t)["a"]); got != "4 of 6, 1" || reads != 1 {
		t.Errorf("%s after %d reads of RBAC, want 4 of 6, 1 after one", got, reads)
	}
}

// A cluster that is held has no number of anything to remove, from the first
// list that calls it held, and says why. Its dangerous grants are counted.
// One that recovers is counted anew.
func TestHeldClusterHasNoRemovals(t *testing.T) {
	secrets := strings.Replace(snapshotYAML, "[pods]", "[secrets]", 1)
	ft := newFleet(t, "a", "b")
	ft.publishRBAC(t, "a", secrets)
	list := ft.summaries(t)
	if got := removals(list["a"]); got != "3 of 3, 1" || list["a"].Summary.Dangerous == 0 {
		t.Fatalf("before: %s, %+v", got, list["a"].Summary)
	}
	ft.pass(t, 16*time.Minute)
	ft.publish(t, "b")
	body := get(ft.h, "/api/v1/clusters").Body.String()
	ft.wait()
	a := body[strings.Index(body, `"name":"a"`):strings.Index(body, `"name":"b"`)]
	if !strings.Contains(a, `"held"`) || strings.Contains(a, `"removals"`) {
		t.Errorf("the first list after its RBAC passed the limit: %s", a)
	}
	list = ft.summaries(t)
	v, _ := ft.view(t, "a")
	if c := list["a"]; c.Held == nil || !c.Held.StaleRBAC || len(c.Held.Reasons) == 0 || c.Summary == nil || c.Summary.Removals != nil ||
		c.Summary.Dangerous == 0 || c.Summary.Dangerous != len(v.Report.Risks.Review) {
		t.Errorf("held: %+v, %+v, %d rows to review", c.Held, c.Summary, len(v.Report.Risks.Review))
	}
	if got := removals(list["b"]); got != "2 of 3, 1" {
		t.Errorf("b, whose collector went on: %s", got)
	}
	ft.publishRBAC(t, "a", secrets)
	if c := ft.list(t)["a"]; c.Held != nil || c.Summary != nil {
		t.Errorf("the first list after it recovered: held %+v, summary %+v", c.Held, c.Summary)
	}
	if got := removals(ft.summaries(t)["a"]); got != "3 of 3, 1" {
		t.Errorf("recovered: %s", got)
	}
}

// A summary counted from RBAC that has passed its limit is not shown, though
// the collector has stored RBAC since and the cluster is not held.
func TestSummaryOfOldRBACIsDropped(t *testing.T) {
	ft := newFleet(t, "a")
	ft.f.Refresh = time.Hour
	ft.summaries(t)
	ft.c.add(14 * time.Minute)
	if c := ft.list(t)["a"]; c.Summary == nil {
		t.Error("dropped at 14m of 15m")
	}
	ft.c.add(2 * time.Minute)
	ft.publish(t, "a")
	if c := ft.list(t)["a"]; c.Held != nil || c.Summary != nil {
		t.Errorf("at 16m: held %+v, summary %+v", c.Held, c.Summary)
	}
	if got := removals(ft.summaries(t)["a"]); got != "2 of 3, 1" {
		t.Errorf("counted anew: %s", got)
	}
}

// An exception counts from the next summary on, and the one before it is not
// shown again. Another cluster's stays.
func TestExceptionDropsItsClustersSummary(t *testing.T) {
	ft := newFleet(t, "a", "b")
	ft.summaries(t)
	ft.except(t, "a", deletePods)
	list, counting := ft.listing(t)
	if !counting || list["a"].Summary != nil || list["b"].Summary == nil {
		t.Errorf("counting %v, a %+v, b %+v", counting, list["a"].Summary, list["b"].Summary)
	}
	list = ft.summaries(t)
	if a, b := removals(list["a"]), removals(list["b"]); a != "1 of 3, 1" || b != "2 of 3, 1" {
		t.Errorf("a %s, b %s", a, b)
	}
}

// A cluster opened since it was counted, with data collected meanwhile, is
// counted again from what its view shows. Until then the last summary stays.
func TestSummaryFollowsTheOpenView(t *testing.T) {
	ft := newFleet(t, "a", "b")
	ft.summaries(t)
	ft.exec(t, `DELETE FROM usage`)
	ft.c.add(time.Minute)
	ft.view(t, "a")
	list, counting := ft.listing(t)
	if !counting || removals(list["a"]) != "2 of 3, 1" {
		t.Errorf("counting %v, a %s", counting, removals(list["a"]))
	}
	list = ft.summaries(t)
	if a, b := removals(list["a"]), removals(list["b"]); a != "3 of 3, 1" || b != "2 of 3, 1" {
		t.Errorf("a %s, b %s", a, b)
	}
	// b's turn comes with the refresh
	ft.c.add(4 * time.Minute)
	if b := removals(ft.summaries(t)["b"]); b != "3 of 3, 1" {
		t.Errorf("b after the refresh: %s", b)
	}
}

// A cluster with no counted request, or whose stored RBAC cannot be read, has
// no numbers and says why. One without stored RBAC says so in held.
func TestClusterWithNothingToCount(t *testing.T) {
	ft := newFleet(t, "broken", "denied", "fine")
	ft.collect(t, "norbac", time.Now())
	ft.exec(t, `UPDATE windows SET events_counted = 0, events_denied = 2 WHERE cluster = 'denied'`)
	ft.exec(t, `UPDATE snapshots SET rbac = 'x' WHERE cluster = 'broken'`)
	list := ft.summaries(t)
	for name, why := range map[string]string{"broken": "Could not read", "denied": "No request was credited: none of the 2 events", "fine": "", "norbac": ""} {
		c := list[name]
		if (c.Summary != nil) != (name == "fine") || !strings.HasPrefix(c.NoView, why) || why == "" && c.NoView != "" {
			t.Errorf("%s: summary %+v, no view because %q", name, c.Summary, c.NoView)
		}
	}
	if c := list["norbac"]; c.Held == nil || !c.StoppedAt.IsZero() {
		t.Errorf("without stored RBAC: %+v", c)
	}
}

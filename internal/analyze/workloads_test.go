package analyze

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

const day = 24 * time.Hour

func week() rbac.Window {
	return rbactest.Heard(rbac.Window{Cluster: "c", Start: start, End: start.Add(7 * day), EventsSeen: 1})
}

// cronJob is demo/report of the ServiceAccount demo/app, created long before
// any window, that last ran at lastRun after the start of week.
func cronJob(schedule string, lastRun time.Duration) rbac.Workload {
	return rbac.Workload{Namespace: "demo", Kind: "CronJob", Name: "report", ServiceAccount: "app", Schedule: schedule,
		Created: start.Add(-300 * day), LastRun: start.Add(lastRun)}
}

// runs is a workload of demo/app with replicas pods, the newest of which
// started at started after the start of week.
func runs(kind, name string, replicas int32, started time.Duration) rbac.Workload {
	w := rbac.Workload{Namespace: "demo", Kind: kind, Name: name, ServiceAccount: "app", Replicas: &replicas}
	if replicas > 0 {
		w.Started, w.Pods = start.Add(started), []string{name + "-1"}
	}
	return w
}

// demo/app may list Secrets and has not. What its workloads say of that.
func TestWorkloadRules(t *testing.T) {
	suspended := func(w rbac.Workload) rbac.Workload { w.Suspended = true; return w }
	created := func(w rbac.Workload, at time.Duration) rbac.Workload { w.Created = start.Add(at); return w }
	never := func(w rbac.Workload) rbac.Workload { w.LastRun = time.Time{}; return w }
	named := func(w rbac.Workload, name string) rbac.Workload { w.Name = name; return w }
	gap := func(from, to time.Duration) rbac.Gap {
		return rbac.Gap{From: start.Add(from), To: start.Add(to), Msg: "not read"}
	}
	web := runs("Deployment", "web", 2, day)
	for name, tc := range map[string]struct {
		workloads []rbac.Workload
		gaps      []rbac.Gap
		idle      time.Duration
		// why is the reason not to call it Unused, and note what to know when
		// it is. "" is none.
		why, note string
	}{
		"none":                       {},
		"a Deployment that runs":     {workloads: []rbac.Workload{web}},
		"a daily CronJob that runs":  {workloads: []rbac.Workload{cronJob("0 3 * * *", 6*day)}},
		"a weekly CronJob that ran":  {workloads: []rbac.Workload{cronJob("0 3 * * 0", 5*day)}},
		"a finished Job":             {workloads: []rbac.Workload{{Namespace: "demo", Kind: "Job", Name: "migrate", ServiceAccount: "app", Pods: []string{"migrate-1"}}}},
		"another ServiceAccount's":   {workloads: []rbac.Workload{{Namespace: "demo", Kind: "CronJob", Name: "x", ServiceAccount: "other", Schedule: "@monthly"}}},
		"another namespace's":        {workloads: []rbac.Workload{{Namespace: "prod", Kind: "CronJob", Name: "x", ServiceAccount: "app", Schedule: "@monthly"}}},
		"a CronJob known by its pod": {workloads: []rbac.Workload{{Namespace: "demo", Kind: "CronJob", Name: "report", ServiceAccount: "app", Pods: []string{"report-1"}}}},
		"a monthly CronJob that ran": {workloads: []rbac.Workload{cronJob("0 3 1 * *", 3*time.Hour)},
			why: "its CronJob demo/report runs less often than the window: up to 31d pass between two runs, and the window is 7d"},
		"a monthly CronJob beside a Deployment that runs": {workloads: []rbac.Workload{web, cronJob("0 3 1 * *", -10*day)},
			why: "its CronJob demo/report runs less often than the window: up to 31d pass between two runs, and the window is 7d"},
		"a weekly CronJob and a shorter threshold": {workloads: []rbac.Workload{cronJob("0 3 * * 0", 5*day)}, idle: 3 * day,
			why: "its CronJob demo/report runs less often than the window: up to 7d pass between two runs, and the window is 3d"},
		"a daily CronJob that stopped": {workloads: []rbac.Workload{cronJob("0 3 * * *", -2*day)},
			why: "its CronJob demo/report did not run in the window: it last ran at 2026-11-29T00:00:00Z"},
		"a daily CronJob that stopped before the threshold": {workloads: []rbac.Workload{cronJob("0 3 * * *", 2*day)}, idle: 3 * day,
			why: "its CronJob demo/report did not run in the window: it last ran at 2026-12-03T00:00:00Z"},
		"a CronJob that never ran": {workloads: []rbac.Workload{never(cronJob("0 3 * * *", 0))},
			why: "its CronJob demo/report did not run in the window: it never ran"},
		"a suspended CronJob that ran": {workloads: []rbac.Workload{suspended(cronJob("0 3 * * *", 6*day))},
			why: "its CronJob demo/report is suspended, so what its next run needs may not be in the window"},
		"a suspended CronJob that did not": {workloads: []rbac.Workload{suspended(cronJob("0 3 * * *", -9*day))},
			why: "its CronJob demo/report did not run in the window and is suspended: it last ran at 2026-11-22T00:00:00Z"},
		"a suspended Job": {workloads: []rbac.Workload{{Namespace: "demo", Kind: "Job", Name: "migrate", ServiceAccount: "app", Suspended: true}},
			why: "its Job demo/migrate is suspended, so what it needs may not be in the window"},
		"a schedule that never comes": {workloads: []rbac.Workload{cronJob("0 0 30 2 *", day)},
			why: `its CronJob demo/report has a schedule that cannot be read or never comes, "0 0 30 2 *", so the window may not show what a run needs`},
		"two such CronJobs": {workloads: []rbac.Workload{named(cronJob("@monthly", day), "second"), cronJob("0 3 * * *", -2*day)},
			why: "its CronJob demo/report did not run in the window: it last ran at 2026-11-29T00:00:00Z (and 1 more workload like it)"},

		// The last run alone is known.
		"the last run after the log ends": {workloads: []rbac.Workload{cronJob("0 3 * * *", 7*day+3*time.Hour)}},
		"the first run after the log ends": {workloads: []rbac.Workload{created(cronJob("0 3 * * *", 7*day+3*time.Hour), 6*day+4*time.Hour)},
			why: "its CronJob demo/report did not run in the window: it last ran at 2026-12-08T03:00:00Z"},
		"the last run in a stretch not read": {workloads: []rbac.Workload{cronJob("0 3 * * *", 6*day)}, gaps: []rbac.Gap{gap(6*day-time.Hour, 6*day+time.Hour)}},
		"every run in stretches not read": {workloads: []rbac.Workload{cronJob("0 3 * * 0", 5*day)}, gaps: []rbac.Gap{gap(5*day-time.Hour, 5*day+time.Hour)},
			why: "its CronJob demo/report did not run in the window: it last ran at 2026-12-06T00:00:00Z"},

		"a Deployment at zero": {workloads: []rbac.Workload{runs("Deployment", "web", 0, 0)},
			why: "its only workload, Deployment demo/web, is scaled to zero"},
		"a DaemonSet with no node, and a finished Job": {workloads: []rbac.Workload{runs("DaemonSet", "agent", 0, 0), {Namespace: "demo", Kind: "Job", Name: "migrate", ServiceAccount: "app", Pods: []string{"migrate-1"}}},
			why: "its only workload, DaemonSet demo/agent, is scaled to zero"},
		"several at zero": {workloads: []rbac.Workload{runs("StatefulSet", "db", 0, 0), runs("Deployment", "web", 0, 0), runs("Deployment", "api", 0, 0)},
			why: "its only workloads are scaled to zero: Deployment demo/api (and 2 more)"},
		"one at zero and one that runs": {workloads: []rbac.Workload{web, runs("StatefulSet", "db", 0, 0)},
			note: "its StatefulSet demo/db is scaled to zero, so what it alone needs may not be in the window"},
		"one at zero and a daily CronJob": {workloads: []rbac.Workload{cronJob("0 3 * * *", 6*day), runs("Deployment", "web", 0, 0)},
			note: "its Deployment demo/web is scaled to zero, so what it alone needs may not be in the window"},

		"a Deployment that started before": {workloads: []rbac.Workload{runs("Deployment", "web", 2, -time.Hour)},
			note: "the pods of its Deployment demo/web started before the window, so startup-only calls are not in the window; restart before acting"},
		"a pod that started before the threshold": {workloads: []rbac.Workload{{Namespace: "demo", Kind: "Pod", Name: "shell", ServiceAccount: "app", Started: start.Add(day), Pods: []string{"shell"}}}, idle: 3 * day,
			note: "its Pod demo/shell started before the window, so startup-only calls are not in the window; restart before acting"},
		"two that started before, and one at zero": {workloads: []rbac.Workload{runs("Deployment", "web", 2, -time.Hour), runs("DaemonSet", "agent", 2, -time.Hour), runs("Deployment", "off", 0, 0)},
			note: "the pods of its DaemonSet demo/agent (and 1 more workload) started before the window, so startup-only calls are not in the window; restart before acting. " +
				"its Deployment demo/off is scaled to zero, so what it alone needs may not be in the window"},
	} {
		t.Run(name, func(t *testing.T) {
			s := bound(rule("get,list", "", "secrets"), saSubject("demo", "app"))
			s = rbactest.Dated(s)
			w := week()
			w.Gaps = tc.gaps
			got := use(sa("demo", "app"), "get", "", "secrets", "a")
			got.FirstSeen, got.LastSeen = w.End, w.End
			usage, _, w := Recent([]rbac.Usage{got}, w, tc.idle)
			w = rbactest.Heard(w)
			opts := Options{Idle: tc.idle, Workloads: rbac.Workloads{Read: true, Items: tc.workloads}}
			f := Analyze(s, usage, w, opts).Findings[0]
			want := rbac.Unused
			if tc.why != "" {
				want = rbac.Unobservable
			}
			if p := f.Permissions[1]; p.Verdict != want || p.Reason != tc.why || f.Permissions[0].Verdict != rbac.Used {
				t.Errorf("list reads %s: %q\nwant %s: %q", p.Verdict, p.Reason, want, tc.why)
			}
			if f.Note != tc.note {
				t.Errorf("note %q\nwant %q", f.Note, tc.note)
			}
			if strings.Contains(tc.why, "; ") {
				t.Errorf("%q would read as two reasons", tc.why)
			}

			// The plan and the check say the same.
			plan := Generate(s, usage, w, opts, []rbac.Subject{sa("demo", "app")})[0]
			change := Check(s, bound(rule("get", "", "secrets"), saSubject("demo", "app")), usage, w, opts)
			var notes, losses []string
			for _, n := range change.Notes {
				notes = append(notes, n.Note)
			}
			for _, l := range change.Losses {
				losses = append(losses, l.Reason)
			}
			if tc.why != "" {
				if len(plan.Keep) != 1 || plan.Keep[0].Why != tc.why || len(plan.Dropped)+len(plan.Notes) != 1 {
					t.Errorf("the plan keeps %+v, drops %+v, notes %q", plan.Keep, plan.Dropped, plan.Notes)
				}
				if !slices.Equal(losses, []string{tc.why}) || change.Unused != 0 || notes != nil {
					t.Errorf("the check loses %q, %d unused, notes %q", losses, change.Unused, notes)
				}
				return
			}
			if len(plan.Keep) != 0 || len(plan.Dropped) != 1 || strings.Join(plan.Notes, "") != tc.note {
				t.Errorf("the plan keeps %+v, drops %+v, notes %q", plan.Keep, plan.Dropped, plan.Notes)
			}
			if losses != nil || change.Unused != 1 || strings.Join(notes, "") != tc.note {
				t.Errorf("the check loses %q, %d unused, notes %q", losses, change.Unused, notes)
			}
		})
	}
}

// The doubt reaches a ServiceAccount bound by its username, and what the
// groups of every ServiceAccount hold. It reaches nobody else.
func TestWorkloadDoubtReachesWhatItsAccountHolds(t *testing.T) {
	group := func(name string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.GroupKind, Name: name} }
	s := rbactest.Dated(bound(podsRead, saSubject("demo", "app"), userSubject("system:serviceaccount:demo:app"), group("system:serviceaccounts"),
		group("system:serviceaccounts:demo"), group("system:authenticated"), saSubject("demo", "other"), group("system:serviceaccounts:prod"), group("devs"), userSubject("alice")))
	second := cronJob("@monthly", 0)
	second.ServiceAccount = "backup"
	res := Analyze(s, nil, week(), Options{IncludeSystem: true, Workloads: rbac.Workloads{Read: true, Items: []rbac.Workload{cronJob("0 3 * * *", -2*day), second}}})
	const own = "its CronJob demo/report did not run in the window: it last ran at 2026-11-29T00:00:00Z"
	member := "its member ServiceAccount demo/app may need it: " + own + " (and 1 more member like it)"
	want := map[string]string{"app": own, "system:serviceaccount:demo:app": own, "system:serviceaccounts": member, "system:serviceaccounts:demo": member, "system:authenticated": member,
		"other": "", "system:serviceaccounts:prod": "", "devs": "", "alice": ""}
	for _, f := range res.Findings {
		if why, ok := want[f.Grant.Subject.Name]; !ok || f.Reason != why || (f.Verdict == rbac.Unused) != (why == "") {
			t.Errorf("%s reads %s: %q, want %q", f.Grant.Subject, f.Verdict, f.Reason, why)
		}
		delete(want, f.Grant.Subject.Name)
	}
	if len(want) > 0 {
		t.Errorf("no finding for %v", want)
	}
}

// A permission that is both too new and a stopped CronJob's is not one that
// only waits: it is no young one, and its reasons are two.
func TestWorkloadDoubtIsNotYoung(t *testing.T) {
	s := bound(podsRead, saSubject("demo", "app"))
	s.RoleBindings[0].ManagedFields = nil
	s.RoleBindings[0].ManagedFields = append(s.RoleBindings[0].ManagedFields, rbactest.Entry(start.Add(day), "subjects"))
	s = rbactest.Dated(s)
	for _, tc := range []struct {
		workloads []rbac.Workload
		young     int
		reasons   int
	}{{nil, 2, 1}, {[]rbac.Workload{cronJob("0 3 * * *", -2*day)}, 0, 2}} {
		res := Analyze(s, nil, week(), Options{Workloads: rbac.Workloads{Read: true, Items: tc.workloads}})
		if n := len(strings.Split(res.Findings[0].Permissions[0].Reason, "; ")); res.Young != tc.young || n != tc.reasons {
			t.Errorf("%d workloads: %d young, want %d; %d reasons, want %d: %s", len(tc.workloads), res.Young, tc.young, n, tc.reasons, res.Findings[0].Reason)
		}
	}
}

// Without the pods another workload may run as the ServiceAccount, and the
// reason does not deny it.
func TestZeroWithoutPods(t *testing.T) {
	s := rbactest.Dated(bound(podsRead, saSubject("demo", "app")))
	workloads := rbac.Workloads{Read: true, Unlisted: rbac.PodKinds, Items: []rbac.Workload{runs("Deployment", "web", 0, 0)}}
	workloads.Items[0].Started = time.Time{}
	p := Analyze(s, nil, week(), Options{Workloads: workloads}).Findings[0].Permissions[0]
	if want := "its only listed workload, Deployment demo/web, is scaled to zero"; p.Verdict != rbac.Unobservable || p.Reason != want {
		t.Errorf("reads %s (%q), want Unobservable (%q)", p.Verdict, p.Reason, want)
	}
}

func TestUnlistedWorkloadsAreSaid(t *testing.T) {
	const cron, zero = "a CronJob that did not run in the window", "a workload scaled to zero"
	for _, tc := range []struct {
		workloads rbac.Workloads
		has, not  []string
	}{
		{rbac.Workloads{}, []string{"The cluster's workloads were not read", cron, zero, "pods, replicasets, jobs, cronjobs, daemonsets, deployments, statefulsets"}, nil},
		{rbac.Workloads{Read: true, Unlisted: rbac.WorkloadKinds}, []string{"cronjobs, daemonsets, deployments, statefulsets were not listed", cron, zero}, []string{"not read"}},
		{rbac.Workloads{Read: true, Unlisted: []string{"cronjobs"}}, []string{"cronjobs were not listed", cron}, []string{zero}},
		{rbac.Workloads{Read: true, Unlisted: []string{"deployments"}}, []string{"deployments were not listed", zero}, []string{cron}},
		{rbac.Workloads{Read: true, Unlisted: rbac.PodKinds}, []string{"jobs, pods, replicasets were not listed, so no note says whose pods"}, []string{cron, zero, "Unused"}},
		{rbac.Workloads{Read: true, Unlisted: []string{"cronjobs", "pods"}}, []string{cron + " needs can read Unused, and no note says whose pods"}, []string{zero}},
	} {
		got := Unlisted(tc.workloads)
		for _, s := range tc.has {
			if !strings.Contains(got, s) {
				t.Errorf("%+v: no %q in %q", tc.workloads, s, got)
			}
		}
		for _, s := range tc.not {
			if strings.Contains(got, s) {
				t.Errorf("%+v: %q in %q", tc.workloads, s, got)
			}
		}
		// A plan that drops something says it too.
		p := Generate(rbactest.Dated(bound(podsRead, saSubject("demo", "app"))), nil, week(), Options{Workloads: tc.workloads}, nil)[0]
		if !slices.Contains(p.Notes, got) {
			t.Errorf("%+v: the plan's notes %q lack it", tc.workloads, p.Notes)
		}
	}
	if got := Unlisted(rbac.Workloads{Read: true}); got != "" {
		t.Errorf("every kind listed: %q", got)
	}
}

func genWorkloads(rng *rand.Rand, w rbac.Window) rbac.Workloads {
	// before, in and after the window
	at := func() time.Time {
		if rng.Intn(5) == 0 {
			return time.Time{}
		}
		return w.Start.Add(time.Duration(rng.Int63n(int64(3 * w.End.Sub(w.Start))))).Add(w.Start.Sub(w.End))
	}
	out := rbac.Workloads{Read: true}
	for i := range rng.Intn(6) {
		l := rbac.Workload{Namespace: []string{"a", "b"}[rng.Intn(2)], Name: fmt.Sprint("w", i), ServiceAccount: []string{"bot", "bot", "bot", "other", "default"}[rng.Intn(5)], Started: at()}
		switch l.Kind = []string{"CronJob", "CronJob", "Deployment", "DaemonSet", "Job", "Pod"}[rng.Intn(6)]; l.Kind {
		case "CronJob":
			l.Schedule = []string{"", "*/5 * * * *", "0 3 * * *", "0 3 * * 1", "@monthly", "never", "@every 50h"}[rng.Intn(7)]
			l.Suspended, l.Created, l.LastRun = rng.Intn(4) == 0, at(), at()
		case "Deployment", "DaemonSet":
			if rng.Intn(4) > 0 {
				l.Replicas = new(int32(rng.Intn(2)))
			}
		case "Job":
			l.Suspended = rng.Intn(3) == 0
		}
		out.Items = append(out.Items, l)
	}
	for _, kind := range slices.Concat(rbac.WorkloadKinds, rbac.PodKinds) {
		if rng.Intn(4) == 0 {
			out.Unlisted = append(out.Unlisted, kind)
		}
	}
	if !out.PodsRead() {
		out.Items = slices.DeleteFunc(out.Items, func(l rbac.Workload) bool { return l.Kind == "Pod" })
		for i := range out.Items {
			out.Items[i].Started = time.Time{}
		}
	}
	return out
}

// Workloads only add doubt. For generated clusters, whose requests went
// through the collector and a store: with any workloads a permission reads
// what it reads without them, or it read Unused or Excepted and is now
// Unobservable. So nothing is proposed for removal that was not before,
// following every proposal still allows every recorded request, and a plan
// takes nothing away that Check could not vouch for.
func TestWorkloadsOnlyAddDoubt(t *testing.T) {
	t.Parallel()
	const seed, cases = 20261231, 400
	p := newPipeline(t)
	stats := map[string]int{}
	type permission struct {
		rbac.Grant
		rbac.Permission
	}
	key := func(g rbac.Grant, p rbac.Permission) string {
		return fmt.Sprint(g.Subject, g.Ref(), p.Verb, " ", p.APIGroup, " ", p.Resource, " ", p.NonResourceURL)
	}
	of := func(res Result) map[string]permission {
		out := map[string]permission{}
		for _, f := range res.Findings {
			for _, p := range f.Permissions {
				out[key(f.Grant, p)] = permission{f.Grant, p}
			}
		}
		return out
	}
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		c := genPlanCluster(rng)
		if rng.Intn(2) == 0 {
			everyone := []string{"system:serviceaccounts", "system:serviceaccounts:a", "system:authenticated"}[rng.Intn(3)]
			c.snap.ClusterRoleBindings = append(c.snap.ClusterRoleBindings, crb("everyone", "cr0", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: everyone}))
		}
		if len(c.requests) == 0 {
			continue
		}
		usage, w := p.collect(c)
		w.End = w.Start.Add(time.Duration(1+rng.Intn(12)) * day)
		w = rbactest.Heard(w)
		opts := Options{IncludeSystem: true}
		opts.Exceptions = someExceptions(rng, Analyze(c.snap, usage, w, opts))
		without := Analyze(c.snap, usage, w, opts)
		opts.Workloads = genWorkloads(rng, w)
		with := Analyze(c.snap, usage, w, opts)
		fail := func(format string, args ...any) {
			if stats["failed"]++; stats["failed"] <= 3 {
				t.Errorf("seed %d: %s\nworkloads %+v\ncluster:\n%s", seed+i, fmt.Sprintf(format, args...), opts.Workloads, c)
			}
		}

		was, is := of(without), of(with)
		if len(was) != len(is) {
			fail("%d permissions, %d without workloads", len(is), len(was))
		}
		for k, p := range is {
			before := was[k].Permission
			switch {
			case reflect.DeepEqual(p.Permission, before):
			case p.Verdict == rbac.Unobservable && (before.Verdict == rbac.Unused || before.Verdict == rbac.Excepted) && p.Reason != "":
				stats["doubted"]++
			case p.Verdict == rbac.Unobservable && before.Verdict == rbac.Unobservable && strings.Contains(p.Reason, "its "):
				stats["reasons"]++
			case p.Verdict == rbac.Used && before.Verdict == rbac.Used:
				stats["used"]++
			default:
				fail("%s reads %s (%s), and without workloads %s (%s)", k, p.Verdict, p.Reason, before.Verdict, before.Reason)
			}
			if p.Verdict == rbac.Unused {
				stats["unused"]++
			}
		}
		for _, f := range with.Findings {
			stats["notes"] += min(len(f.Note), 1)
			if f.Verdict == rbac.Unused && !slices.ContainsFunc(without.Findings, func(b rbac.Finding) bool {
				return b.Grant.Subject == f.Grant.Subject && b.Grant.Ref() == f.Grant.Ref() && b.Verdict == rbac.Unused
			}) {
				fail("%s via %s is newly Unused", f.Grant.Subject, f.Grant.Binding)
			}
		}
		for _, r := range with.Removals {
			for _, s := range r.Subjects {
				if !slices.ContainsFunc(without.Removals, func(b Removal) bool {
					return b.Binding == r.Binding && slices.Contains(b.Subjects, s) && (b.WholeBinding || !r.WholeBinding)
				}) {
					fail("%s is newly proposed for removal from %s", s, r.Binding)
				}
			}
		}
		for _, r := range with.Risks.Remove {
			if !slices.ContainsFunc(without.Risks.Remove, func(b rbac.RiskRow) bool { return b.Subject == r.Subject && b.GrantRef == r.GrantRef }) {
				fail("%s via %s is newly under Remove first", r.Subject, r.Binding)
			}
		}
		if with.Young > without.Young {
			fail("%d young, %d without workloads", with.Young, without.Young)
		}
		if lost := denied(c, with); len(lost) > 0 {
			fail("following the analysis denies\n%s", showRequests(lost))
		}
		for _, plan := range Generate(c.snap, usage, w, opts, nil) {
			after, err := operate(c.snap, plan)
			if err != nil {
				t.Fatal(err)
			}
			got := Check(c.snap, after, usage, w, opts)
			if problems := append(quiet(got), checkProblems(c, after, got)...); len(problems) > 0 {
				fail("the plan of %s: %s", plan.Subject, strings.Join(problems, "\n"))
			}
			stats["plans"]++
		}
	}
	t.Log(stats)
	if stats["failed"] > 0 {
		t.Errorf("%d failures", stats["failed"])
	}
	for _, what := range []string{"doubted", "reasons", "unused", "notes", "plans"} {
		if stats[what] < 100 {
			t.Errorf("%d %s: the property is barely exercised", stats[what], what)
		}
	}
}

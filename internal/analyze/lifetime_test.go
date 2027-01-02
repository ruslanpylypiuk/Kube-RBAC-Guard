package analyze

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// A role gives the subjects of its binding a rule it had before the window,
// but the role and the binding were changed later, or do not say when. Each
// case is what one way of writing an object leaves in its managedFields.
func TestGrantThatMayHaveChangedInsideTheWindowIsUnobservable(t *testing.T) {
	w := window()
	before, inside := w.Start.Add(-time.Hour), w.End.Add(-5*time.Minute)
	entry := rbactest.Entry
	const (
		since    = ", so this grant may have existed for only 5m of the 24h window"
		noFields = " has no managedFields, so a change of its "
		noTime   = " in managedFields, so a change of them inside the window would not show"
	)
	for _, tc := range []struct {
		name string
		// role and binding are the managedFields of each; nil is old.
		role, binding []metav1.ManagedFieldsEntry
		reason        string // empty: Unused
	}{
		{"nothing changed since before the window", nil, nil, ""},
		{"a rule added inside it", []metav1.ManagedFieldsEntry{entry(inside, "rules")}, nil,
			"ClusterRole reader last changed at 2026-12-01T23:55:00Z, maybe in its rules" + since},
		{"a rule added by a second manager", []metav1.ManagedFieldsEntry{entry(before, "rules"), entry(inside, "rules")}, nil,
			"ClusterRole reader last changed at"},
		{"a subject added inside it", nil, []metav1.ManagedFieldsEntry{entry(inside, "subjects")},
			"ClusterRoleBinding readers last changed at 2026-12-01T23:55:00Z, maybe in its subjects" + since},
		{"both changed: the later one speaks", []metav1.ManagedFieldsEntry{entry(inside, "rules")}, []metav1.ManagedFieldsEntry{entry(w.Start.Add(time.Hour), "subjects")},
			"ClusterRole reader last changed at"},
		{"a label alone changed inside it", []metav1.ManagedFieldsEntry{entry(before, "rules"), entry(inside, "metadata")}, nil,
			"ClusterRole reader last changed at"},
		{"the same rules applied by a second manager, which gets no time", []metav1.ManagedFieldsEntry{entry(before, "rules"), entry(time.Time{}, "rules")}, nil, ""},
		{"no managedFields on the role", []metav1.ManagedFieldsEntry{}, nil,
			"ClusterRole reader" + noFields + "rules inside the window would not show"},
		{"no managedFields on the binding", nil, []metav1.ManagedFieldsEntry{},
			"ClusterRoleBinding readers" + noFields + "subjects inside the window would not show"},
		{"server-side apply after a client-side one took the rules' time", []metav1.ManagedFieldsEntry{entry(time.Time{}, "rules")}, nil,
			"ClusterRole reader has no time for its rules" + noTime},
		{"only a label has a time", []metav1.ManagedFieldsEntry{entry(time.Time{}, "rules"), entry(before, "metadata")}, nil,
			"ClusterRole reader has no time for its rules" + noTime},
		{"only the roleRef of the binding has a time", nil, []metav1.ManagedFieldsEntry{entry(before, "roleRef"), entry(time.Time{}, "subjects")},
			"ClusterRoleBinding readers has no time for its subjects" + noTime},
		{"an undated role, and a binding changed inside it", []metav1.ManagedFieldsEntry{}, []metav1.ManagedFieldsEntry{entry(inside, "subjects")},
			"ClusterRoleBinding readers last changed at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, b := clusterRole("reader", podsRead), crb("readers", "reader", saSubject("app", "x"))
			r.CreationTimestamp, b.CreationTimestamp = metav1.NewTime(before), metav1.NewTime(before)
			if tc.role != nil {
				r.ManagedFields = tc.role
			}
			if tc.binding != nil {
				b.ManagedFields = tc.binding
			}
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{b}}
			res := Analyze(s, nil, w, Options{})
			f := findings(res, "readers")[0]
			want := rbac.Unobservable
			if tc.reason == "" {
				want = rbac.Unused
			}
			if f.Verdict != want || !strings.Contains(f.Reason, tc.reason) {
				t.Errorf("%s (%q), want %s (%q)", f.Verdict, f.Reason, want, tc.reason)
			}
			if proposed := len(res.Removals) > 0 || f.Suggestion != nil; proposed != (want == rbac.Unused) {
				t.Errorf("removals %+v, suggestion %+v with verdict %s", res.Removals, f.Suggestion, f.Verdict)
			}

			// use of the rule is evidence whatever its age
			used := Analyze(s, []rbac.Usage{use(sa("app", "x"), "get", "", "pods", "app")}, w, Options{})
			f = findings(used, "readers")[0]
			if f.Verdict != rbac.Used || (f.Suggestion != nil) != (want == rbac.Unused) {
				t.Errorf("used: %s with suggestion %+v, want Used, narrowed only when dated", f.Verdict, f.Suggestion)
			}
		})
	}
}

// A field below the top level that is named as rules are does not date them:
// here an annotation with the key rules.
func TestAnAnnotationNamedRulesDatesNoRule(t *testing.T) {
	w := window()
	r := clusterRole("reader", podsRead)
	old := rbactest.Entry(w.Start.Add(-time.Hour), "metadata")
	old.FieldsV1.SetRawString(`{"f:metadata":{"f:annotations":{".":{},"f:rules":{}}}}`)
	r.ManagedFields = []metav1.ManagedFieldsEntry{old, rbactest.Entry(time.Time{}, "rules")}
	res := Analyze(rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("readers", "reader", saSubject("app", "x"))}}, nil, w, Options{})
	if f := findings(res, "readers")[0]; f.Verdict != rbac.Unobservable || !strings.Contains(f.Reason, "has no time for its rules") {
		t.Errorf("%s (%q), want Unobservable for want of a time", f.Verdict, f.Reason)
	}
}

// A shorter idle threshold starts the window later, past the change, so the
// grant can be judged on the days since.
func TestGrantChangedBeforeTheIdleThresholdIsJudged(t *testing.T) {
	w := window()
	r := clusterRole("reader", podsRead)
	r.ManagedFields = []metav1.ManagedFieldsEntry{rbactest.Entry(w.Start.Add(6*time.Hour), "rules")}
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("readers", "reader", saSubject("app", "x"))}}
	for idle, want := range map[time.Duration]rbac.Verdict{0: rbac.Unobservable, 12 * time.Hour: rbac.Unused} {
		usage, _, recent := Recent(nil, w, idle)
		if f := findings(Analyze(s, usage, recent, Options{Idle: idle}), "readers")[0]; f.Verdict != want {
			t.Errorf("idle %s: %s (%q), want %s", idle, f.Verdict, f.Reason, want)
		}
	}
}

// Young counts the permissions that would read Unused if the role were older,
// and no other.
func TestYoungCountsWhatOnlyTheAgeKeepsFromUnused(t *testing.T) {
	w := window()
	inside := metav1.NewTime(w.End.Add(-time.Hour))
	changed := func(r *rbacv1.ClusterRole) {
		r.ManagedFields = []metav1.ManagedFieldsEntry{rbactest.Entry(inside.Time, "rules")}
	}
	app := rbacv1.PolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}}
	keep := rbac.Exception{ID: "e", Target: rbac.Target{Subject: sa("app", "x"), Scope: rbac.SubjectScope()}}
	for _, tc := range []struct {
		name  string
		edit  func(*rbacv1.ClusterRole)
		who   rbacv1.Subject
		usage []rbac.Usage
		opts  Options
		want  int
	}{
		{"changed inside the window", changed, saSubject("app", "x"), nil, Options{}, 2},
		{"created inside the window", func(r *rbacv1.ClusterRole) { r.CreationTimestamp = inside }, saSubject("app", "x"), nil, Options{}, 2},
		{"old", func(*rbacv1.ClusterRole) {}, saSubject("app", "x"), nil, Options{}, 0},
		{"no time at all, which no threshold cures", func(r *rbacv1.ClusterRole) { r.ManagedFields = nil }, saSubject("app", "x"), nil, Options{}, 0},
		{"one of the two used", changed, saSubject("app", "x"), []rbac.Usage{use(sa("app", "x"), "get", "", "pods", "app")}, Options{}, 1},
		{"excepted", changed, saSubject("app", "x"), nil, Options{Exceptions: []rbac.Exception{keep}}, 0},
		{"held", changed, saSubject("app", "x"), nil, Options{Hold: []string{"the log is old"}}, 0},
		{"names not recorded either", func(r *rbacv1.ClusterRole) { changed(r); r.Rules[0].ResourceNames = []string{"a"} }, saSubject("app", "x"), nil, Options{}, 0},
		{"hidden", changed, saSubject("kube-system", "coredns"), nil, Options{}, 0},
		{"shown with the rest", changed, saSubject("kube-system", "coredns"), nil, Options{IncludeSystem: true}, 2},
	} {
		r := clusterRole("reader", app)
		tc.edit(&r)
		s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("readers", "reader", tc.who)}}
		if got := Analyze(s, tc.usage, w, tc.opts).Young; got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// An exception takes from Young the permissions it covers and that were in it.
// One that is Unobservable for another reason never was.
func TestExceptionsTakeFromYoungOnlyWhatItCounts(t *testing.T) {
	granting := func(resources ...string) demo {
		return demo{rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: resources}}}
	}
	// the collector first read configmaps and secrets two hours before the window's end
	was, now := granting("nodes/metrics"), granting("nodes/metrics", "configmaps", "secrets")
	dates := collected(map[time.Duration]demo{-time.Hour: was, 22*time.Hour - 5*time.Minute: was, 22 * time.Hour: now})
	dates = dates.ReadBy(now.snapshot(), dates.CheckedAt, 0)
	w, opts := window(), Options{Dates: &dates}
	prepared, plain := Prepare(now.snapshot(), nil, w, opts), Analyze(now.snapshot(), nil, w, opts)
	rule, err := rbac.RuleScope(0)
	if err != nil {
		t.Fatal(err)
	}
	one := func(resource string) rbac.Scope {
		s, err := rbac.PermissionScope(0, "get", "", resource, "")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, tc := range []struct {
		name   string
		scopes []rbac.Scope
		want   int
	}{
		{"none", nil, 2},
		{"the old one", []rbac.Scope{one("nodes/metrics")}, 2},
		{"a new one", []rbac.Scope{one("secrets")}, 1},
		{"the old one and a new one", []rbac.Scope{one("nodes/metrics"), one("secrets")}, 1},
		{"the rule", []rbac.Scope{rule}, 0},
	} {
		opts.Exceptions = nil
		for i, s := range tc.scopes {
			opts.Exceptions = append(opts.Exceptions, exceptionFor(strconv.Itoa(i), plain.Findings[0], s))
		}
		if anew, again := Analyze(now.snapshot(), nil, w, opts).Young, prepared.With(opts.Exceptions).Young; anew != tc.want || again != tc.want {
			t.Errorf("%s: %d, and %d from the kept analysis, want %d", tc.name, anew, again, tc.want)
		}
	}
}

// A snapshot with no managedFields at all, as kubectl writes one by default,
// is told apart from one in which some object lacks them.
func TestUntrackedSnapshot(t *testing.T) {
	bare, dated := clusterRole("bare", podsRead), clusterRole("dated", podsRead)
	bare.ManagedFields = nil
	for _, tc := range []struct {
		name  string
		roles []rbacv1.ClusterRole
		want  bool
	}{
		{"none has them", []rbacv1.ClusterRole{bare}, true},
		{"one has them", []rbacv1.ClusterRole{bare, dated}, false},
		{"no object", nil, false},
	} {
		if got := Analyze(rbac.Snapshot{ClusterRoles: tc.roles}, nil, window(), Options{}).Untracked; got != tc.want {
			t.Errorf("%s: untracked %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A plan leaves alone a binding that changed inside the window or may have.
// Another window settles only the first, and without an idle threshold no
// other window comes, so the advice names the flag.
func TestPlanKeepsBindingsThatMayHaveChanged(t *testing.T) {
	w := window()
	const (
		flag  = "a plan without --idle reads the whole window, where that never ends: once the log covers 7 days since, pass --idle 168h to judge the last 7 days alone"
		again = "generate again once a whole window has passed"
	)
	for name, tc := range map[string]struct {
		fields []metav1.ManagedFieldsEntry
		idle   time.Duration
		why    string
		advice string
	}{
		"changed inside the window":      {[]metav1.ManagedFieldsEntry{rbactest.Entry(w.End.Add(-time.Hour), "rules")}, 0, "ClusterRole reader last changed at", flag},
		"changed, and an idle threshold": {[]metav1.ManagedFieldsEntry{rbactest.Entry(w.End.Add(-time.Hour), "rules")}, 24 * time.Hour, "ClusterRole reader last changed at", again},
		"no managedFields":               {nil, 0, "ClusterRole reader has no managedFields", ""},
		"no time":                        {[]metav1.ManagedFieldsEntry{rbactest.Entry(time.Time{}, "rules")}, 0, "ClusterRole reader has no time for its rules", ""},
	} {
		r := clusterRole("reader", podsRead)
		r.ManagedFields = tc.fields
		s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, RoleBindings: []rbacv1.RoleBinding{roleBinding("app", "readers", "reader", userSubject("alice"))}}
		p := Generate(s, []rbac.Usage{use(alice, "get", "", "pods", "app")}, w, Options{Idle: tc.idle}, []rbac.Subject{alice})[0]
		if len(p.Leave)+len(p.Roles)+len(p.Dropped) != 0 || len(p.Keep) != 1 {
			t.Errorf("%s: the plan changes something: %+v", name, p)
			continue
		}
		why := p.Keep[0].Why
		if _, advice, _ := strings.Cut(why, "; "); !strings.HasPrefix(why, tc.why) || advice != tc.advice {
			t.Errorf("%s: kept because %q, want %q, with the advice %q", name, why, tc.why, tc.advice)
		}
	}
}

// Of a role two subjects share, a change of one binding casts doubt on that
// binding alone, and the role's rule stays whole for it.
func TestChangedBindingLeavesTheOthersJudged(t *testing.T) {
	w := window()
	joined := roleBinding("app", "joined", "reader", saSubject("app", "old"), saSubject("app", "late"))
	joined.ManagedFields = []metav1.ManagedFieldsEntry{rbactest.Entry(w.End.Add(-time.Hour), "subjects")}
	res := Analyze(rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("reader", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{joined, roleBinding("app", "other", "reader", saSubject("app", "idle"))}}, nil, w, Options{})
	for _, f := range findings(res, "joined") {
		if f.Verdict != rbac.Unobservable {
			t.Errorf("%s in the changed binding: %s", f.Grant.Subject, f.Verdict)
		}
	}
	if f := findings(res, "other")[0]; f.Verdict != rbac.Unused || f.Suggestion != nil {
		t.Errorf("the untouched binding: %s with suggestion %+v, want Unused and the rule kept", f.Verdict, f.Suggestion)
	}
	if !slices.ContainsFunc(res.Removals, func(r Removal) bool { return r.Binding.Name == "other" }) || len(res.Removals) != 1 {
		t.Errorf("removals %+v, want the untouched binding alone", res.Removals)
	}
}

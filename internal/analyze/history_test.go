package analyze

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// past is a cluster's stored history, the births beside it, and the read that
// follows.
type past struct {
	stored rbac.History
	births []rbac.Birth
	began  time.Time
	age    time.Duration
}

// dates is what a reader of c judges by, nil without a history.
func (c cluster) dates() *rbac.History {
	if c.past == nil {
		return nil
	}
	h := c.past.stored.ReadBy(c.snap, c.past.began, c.past.age)
	h.Births = c.past.births
	return &h
}

// meta calls f with every object of s.
func meta(s *rbac.Snapshot, f func(ref rbac.ObjectRef, m *metav1.ObjectMeta, field string)) {
	for i := range s.Roles {
		r := &s.Roles[i]
		f(rbac.ObjectRef{Kind: rbac.KindRole, Namespace: r.Namespace, Name: r.Name}, &r.ObjectMeta, "rules")
	}
	for i := range s.ClusterRoles {
		r := &s.ClusterRoles[i]
		f(rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: r.Name}, &r.ObjectMeta, "rules")
	}
	for i := range s.RoleBindings {
		b := &s.RoleBindings[i]
		f(rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, &b.ObjectMeta, "subjects")
	}
	for i := range s.ClusterRoleBindings {
		b := &s.ClusterRoleBindings[i]
		f(rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: b.Name}, &b.ObjectMeta, "subjects")
	}
}

// genPast gives c's objects times of their own around the window's start, and
// some of its ServiceAccounts a birth, and folds up to four reads of what the
// cluster may have been before.
func genPast(rng *rand.Rand, c cluster) cluster {
	c = c.clone()
	around := func() time.Time {
		return start.Add([]time.Duration{-72 * time.Hour, -time.Hour, -time.Second, 0, time.Second, 5 * time.Minute, time.Hour}[rng.Intn(7)])
	}
	meta(&c.snap, func(_ rbac.ObjectRef, m *metav1.ObjectMeta, field string) {
		switch rng.Intn(20) {
		case 0:
			m.CreationTimestamp = metav1.NewTime(around())
		case 1:
			m.ManagedFields = []metav1.ManagedFieldsEntry{rbactest.Entry(around(), field)}
		case 2:
			m.ManagedFields = []metav1.ManagedFieldsEntry{rbactest.Entry(around(), "metadata"), rbactest.Entry(time.Time{}, field)}
		case 3:
			m.ManagedFields = nil
		}
	})
	p := &past{}
	for _, s := range requesters {
		if s.Kind == rbac.KindServiceAccount && rng.Intn(5) == 0 {
			p.births = append(p.births, rbac.Birth{Namespace: s.Namespace, Name: s.Name, At: around()})
		}
	}
	at := start.Add(-time.Duration(rng.Intn(4)) * time.Hour)
	for range 1 + rng.Intn(4) {
		was := c.clone()
		for range rng.Intn(4) {
			if cuts := reductions(cluster{snap: was.snap}); len(cuts) > 0 {
				cuts[rng.Intn(len(cuts))](&was)
			}
		}
		if rng.Intn(3) == 0 { // the times of the objects moved since
			meta(&was.snap, func(_ rbac.ObjectRef, m *metav1.ObjectMeta, field string) { m.ManagedFields = rbactest.Old(field) })
		}
		p.stored = rbac.Fold(p.stored, rbac.ReadOf(was.snap, at, rbac.Date{At: at, By: rbac.ByRead}), rng.Intn(3) > 0)
		p.stored.Gap = rbac.GapFor(5 * time.Minute)
		at = at.Add([]time.Duration{5 * time.Minute, time.Hour, start.Sub(at)}[rng.Intn(3)].Abs())
	}
	p.age = []time.Duration{0, time.Minute, 5 * time.Hour, -time.Minute}[rng.Intn(4)]
	p.began = p.stored.CheckedAt.Add(p.age)
	if rng.Intn(4) == 0 { // a stored snapshot older than the history
		p.began = p.stored.CheckedAt.Add(-time.Minute)
	}
	c.past = p
	return c
}

// newest is since when the grant g holds p, by the history, by the creation of
// its objects and by the birth of its subject, looked up atom by atom.
func newest(c cluster, dates *rbac.History, g rbac.Grant, p rbac.Permission) rbac.Date {
	out := dates.Held(g.Binding, g.Subject)
	later := func(d rbac.Date) {
		if d.After(out) {
			out = d
		}
	}
	t := tuple{verb: p.Verb, apiGroup: p.APIGroup, resource: p.Resource, url: p.NonResourceURL}
	for _, a := range t.atoms(g.Rule.ResourceNames) {
		later(dates.Held(g.Role, a))
	}
	meta(&c.snap, func(ref rbac.ObjectRef, m *metav1.ObjectMeta, _ string) {
		if (ref == g.Role || ref == g.Binding) && !m.CreationTimestamp.IsZero() {
			later(rbac.Date{At: m.CreationTimestamp.UTC(), By: rbac.ByOwn})
		}
	})
	for _, b := range dates.Births {
		if g.Subject.Username() == "system:serviceaccount:"+b.Namespace+":"+b.Name {
			later(rbac.Date{At: b.At, By: rbac.ByLog})
		}
	}
	return out
}

// tooNew says whether nothing shows that what d dates was granted before the
// window.
func tooNew(d rbac.Date, w rbac.Window) bool {
	switch {
	case d.At.IsZero():
		return true
	case d.By == rbac.ByOwn: // the write may have come up to a second later
		return !d.At.Add(time.Second).Before(w.Start)
	}
	return !d.At.Before(w.Start)
}

// historyProblems compares the analysis of c by its history with the one of
// the same RBAC when all of it is old.
func historyProblems(c cluster, usage []rbac.Usage, w rbac.Window, excs []rbac.Exception) (out []string, unseen int) {
	opts := Options{IncludeSystem: true, Exceptions: excs}
	old := Analyze(rbactest.Dated(undated(c).snap), usage, w, opts)
	opts.Dates = c.dates()
	res := Analyze(c.snap, usage, w, opts)
	bad := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }

	type id struct {
		grant grantID
		p     rbac.Permission
	}
	key := func(s rbac.Subject, ref rbac.GrantRef, p rbac.Permission) id {
		return id{grantID{s, ref}, rbac.Permission{Verb: p.Verb, APIGroup: p.APIGroup, Resource: p.Resource, NonResourceURL: p.NonResourceURL}}
	}
	isNew, young := map[id]bool{}, 0
	for fi, f := range res.Findings {
		was := old.Findings[fi]
		for pi, p := range f.Permissions {
			held, before := newest(c, opts.Dates, f.Grant, p), was.Permissions[pi]
			fresh := tooNew(held, w)
			name := fmt.Sprintf("%s of %s via %s, held since %v", formatTuple(p), f.Grant.Subject, f.Grant.Binding, held)
			switch {
			case before.Verdict == rbac.Used:
				if p != before {
					bad("%s: %+v, want it used as before", name, p)
				}
			case !fresh:
				if p != before {
					bad("%s: %+v, want %+v as with no history", name, p, before)
				}
			case p.Verdict != rbac.Unobservable || p.Reason == "" || p.HeldSince.By == "" || !p.HeldSince.At.Equal(held.At):
				bad("%s: %+v, want Unobservable with that date", name, p)
			}
			if !fresh {
				continue
			}
			unseen++
			if before.Verdict == rbac.Unused && p.HeldSince.By != rbac.ByNone {
				young++
			}
			isNew[key(f.Grant.Subject, f.Grant.Ref(), p)] = true
			if f.Verdict == rbac.Unused || f.Verdict == rbac.Redundant || f.Verdict == rbac.Excepted {
				bad("%s: its rule reads %s", name, f.Verdict)
			}
			if s := f.Suggestion; s != nil {
				rule := tuple{verb: p.Verb, apiGroup: p.APIGroup, resource: p.Resource, url: p.NonResourceURL}.rule(nil)
				if s.Action != rbac.NarrowRule || !slices.ContainsFunc(s.Rules, func(r rbacv1.PolicyRule) bool { return covers(r, rule) }) {
					bad("%s: %s to %v takes it away", name, s.Action, s.Rules)
				}
			}
			for _, rm := range res.Removals {
				if rm.Binding == f.Grant.Binding && (rm.WholeBinding || slices.Contains(rm.Subjects, f.Grant.Subject)) {
					bad("%s: removal of %v", name, rm)
				}
			}
		}
	}
	if res.Young != young {
		bad("%d permissions are counted as young, want the %d dated ones that read Unused when old", res.Young, young)
	}
	for list, rows := range map[string][]rbac.RiskRow{"Remove": res.Risks.Remove, "Narrow": res.Risks.Narrow} {
		for _, r := range rows {
			for _, p := range r.Permissions {
				if isNew[key(r.Subject, r.GrantRef, p)] {
					bad("%s of %s via %s is in Risks.%s", formatTuple(p), r.Subject, r.Binding, list)
				}
			}
		}
	}
	if lost := denied(c, res); len(lost) > 0 {
		bad("following the analysis denies %s", showRequests(lost))
	}
	for _, plan := range Generate(c.snap, usage, w, opts, requesters) {
		for _, d := range plan.Dropped {
			if isNew[key(plan.Subject, d.GrantRef, d.Permission)] {
				bad("%s of %s via %s is dropped", formatTuple(d.Permission), plan.Subject, d.Binding)
			}
		}
	}
	return out, unseen
}

// covers reports whether r lists all that rule, of one tuple, does.
func covers(r, rule rbacv1.PolicyRule) bool {
	has := func(list, one []string) bool {
		return !slices.ContainsFunc(one, func(s string) bool { return !slices.Contains(list, s) })
	}
	return has(r.Verbs, rule.Verbs) && has(r.APIGroups, rule.APIGroups) && has(r.Resources, rule.Resources) && has(r.NonResourceURLs, rule.NonResourceURLs)
}

func formatTuple(p rbac.Permission) string {
	return p.Verb + " " + p.Resource + p.NonResourceURL + "." + p.APIGroup
}

// undated is c without its history or any time of its objects.
func undated(c cluster) cluster {
	c = c.clone()
	c.past = nil
	meta(&c.snap, func(_ rbac.ObjectRef, m *metav1.ObjectMeta, _ string) {
		m.CreationTimestamp, m.ManagedFields = metav1.Time{}, nil
	})
	return c
}

// Whatever a history tells, what was granted for only part of the window is
// Unobservable by its date and nothing proposes to take it away, use stays use,
// and everything else reads as it does when all of it is old. Following the
// suggestions still keeps every recorded request.
func TestHistoryDoubtsWhatIsNewAndNothingElse(t *testing.T) {
	t.Parallel()
	const seed, cases, pasts = 20261224, 150, 5
	p := newPipeline(t)
	excepted := func(c cluster, usage []rbac.Usage, w rbac.Window) []rbac.Exception {
		return someExceptions(rand.New(rand.NewSource(seed)), Analyze(rbactest.Dated(undated(c).snap), usage, w, Options{IncludeSystem: true}))
	}
	failed, doubted := 0, 0
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		base := genPlanCluster(rng)
		if len(base.requests) == 0 {
			continue
		}
		usage, w := p.collect(base)
		excs := excepted(base, usage, w)
		for range pasts {
			c := genPast(rng, base)
			out, unseen := historyProblems(c, usage, w, excs)
			doubted += unseen
			if len(out) == 0 {
				continue
			}
			if failed++; failed == 1 {
				again := func(c cluster) []string {
					usage, w := p.collect(c)
					out, _ := historyProblems(c, usage, w, excepted(c, usage, w))
					return out
				}
				small := shrink(c, func(c cluster) bool { return len(again(c)) > 0 })
				t.Errorf("seed %d:\n  %s\nshrunk:\n%s  %s", seed+i, strings.Join(out, "\n  "), small, strings.Join(again(small), "\n  "))
			}
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d histories break a property", failed, cases*pasts)
	}
	if doubted < cases*pasts {
		t.Errorf("only %d permissions are new; the property is barely exercised", doubted)
	}
	t.Logf("%d permissions are new", doubted)
}

// demo is a cluster with one role and one binding of the same name.
type demo struct {
	noRole   bool
	rules    []rbacv1.PolicyRule
	subjects []rbacv1.Subject
	role     metav1.ObjectMeta
	binding  metav1.ObjectMeta
}

func (d demo) snapshot() rbac.Snapshot {
	meta := func(m metav1.ObjectMeta, field string) metav1.ObjectMeta {
		m.Namespace, m.Name = "demo", "grows"
		if m.ManagedFields == nil {
			m.ManagedFields = rbactest.Old(field)
		}
		return m
	}
	if d.subjects == nil {
		d.subjects = []rbacv1.Subject{saSubject("demo", "app")}
	}
	s := rbac.Snapshot{RoleBindings: []rbacv1.RoleBinding{{ObjectMeta: meta(d.binding, "subjects"), Subjects: d.subjects,
		RoleRef: rbacv1.RoleRef{Kind: rbac.KindRole, Name: "grows"}}}}
	if !d.noRole {
		s.Roles = []rbacv1.Role{{ObjectMeta: meta(d.role, "rules"), Rules: d.rules}}
	}
	return s
}

// collected is the history of a collector with the default refresh that read
// each state at its offset from the window's start.
func collected(states map[time.Duration]demo) rbac.History {
	var h rbac.History
	for _, after := range slices.Sorted(maps.Keys(states)) {
		at := window().Start.Add(after)
		gap := rbac.GapFor(5 * time.Minute)
		h = rbac.Fold(h, rbac.ReadOf(states[after].snapshot(), at, rbac.Date{At: at, By: rbac.ByRead}), h.Watched(at, gap))
		h.Gap = gap
	}
	return h
}

// What each kind of date says, of which permissions, and what it leaves alone.
// The window is 24h.
func TestReasonsOfDates(t *testing.T) {
	const h, m = time.Hour, time.Minute
	pods := rule("get", "", "pods")
	named := func(names ...string) rbacv1.PolicyRule {
		r := rule("get", "", "configmaps")
		r.ResourceNames = names
		return r
	}
	at := func(after time.Duration, field string) metav1.ObjectMeta {
		return metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(window().Start.Add(after), field)}}
	}
	noTime := metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(time.Time{}, "rules")}}
	born := func(after time.Duration) metav1.ObjectMeta {
		return metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(window().Start.Add(after))}
	}
	old := demo{rules: []rbacv1.PolicyRule{pods}}
	for _, tc := range []struct {
		name   string
		states map[time.Duration]demo
		// now is what the reader finds, age after the last read.
		now demo
		age time.Duration
		// want has the reason of each permission that is too new, by its verb
		// and resource. Any other reads Unused.
		want map[string]string
		by   rbac.DatedBy
		// keeps is set when a plan keeps the binding.
		keeps bool
	}{
		{name: "nothing changed", states: map[time.Duration]demo{-h: old, 22 * h: old}, now: old},
		{name: "a rule added to an old role", states: map[time.Duration]demo{22*h - 5*m: old, 22 * h: {rules: []rbacv1.PolicyRule{pods, rule("list", "", "configmaps")}}},
			now:  demo{rules: []rbacv1.PolicyRule{pods, rule("list", "", "configmaps")}},
			want: map[string]string{"list configmaps": "list configmaps was first read in Role demo/grows at 2026-12-01T22:00:00Z, so it was held for only 2h of the 24h window"}, by: rbac.ByRead},
		{name: "a verb and a resource added to a rule", states: map[time.Duration]demo{22*h - 5*m: old, 22 * h: {rules: []rbacv1.PolicyRule{rule("get,list", "", "pods,secrets")}}},
			now: demo{rules: []rbacv1.PolicyRule{rule("get,list", "", "pods,secrets")}},
			want: map[string]string{
				"get secrets":  "get secrets, list pods and list secrets were first read in Role demo/grows at 2026-12-01T22:00:00Z, so they were held for only 2h of the 24h window",
				"list pods":    "get secrets, list pods and list secrets were first read",
				"list secrets": "get secrets, list pods and list secrets were first read"}, by: rbac.ByRead},
		{name: "a wildcard in another group", states: map[time.Duration]demo{22*h - 5*m: old, 22 * h: {rules: []rbacv1.PolicyRule{pods, rule("get,list,watch,update", "apps", "scales")}}},
			now: demo{rules: []rbacv1.PolicyRule{pods, rule("get,list,watch,update", "apps", "scales")}},
			want: map[string]string{
				"get scales": "get scales.apps, list scales.apps, watch scales.apps and 1 more were first read in", "list scales": "1 more", "watch scales": "1 more", "update scales": "1 more"}, by: rbac.ByRead},
		{name: "the names of a rule grow", states: map[time.Duration]demo{22*h - 5*m: {rules: []rbacv1.PolicyRule{named("a")}}, 22 * h: {rules: []rbacv1.PolicyRule{named("a", "b")}}},
			now:  demo{rules: []rbacv1.PolicyRule{named("a", "b")}},
			want: map[string]string{"get configmaps": `get configmaps "b" was first read in Role demo/grows at`}, by: rbac.ByRead},
		{name: "a label written while the collector runs", states: map[time.Duration]demo{22*h - 5*m: old, 22 * h: {rules: old.rules, role: at(21*h, "rules"), binding: at(21*h, "subjects")}},
			now: demo{rules: old.rules, role: at(21*h, "rules"), binding: at(21*h, "subjects")}},
		{name: "a change while no collector read", states: map[time.Duration]demo{-h: old, 22 * h: {rules: old.rules, role: at(h, "rules")}}, now: demo{rules: old.rules, role: at(h, "rules")},
			want: map[string]string{"get pods": "Role demo/grows changed while no collector read this cluster's RBAC, and was read again at 2026-12-01T22:00:00Z, so this grant may have existed for only 2h of the 24h window"}, by: rbac.ByUnread, keeps: true},
		{name: "changed inside the window before the first read", states: map[time.Duration]demo{22 * h: {rules: old.rules, role: at(12*h, "rules")}}, now: demo{rules: old.rules, role: at(12*h, "rules")},
			want: map[string]string{"get pods": "Role demo/grows last changed at 2026-12-01T12:00:00Z, maybe in its rules, so this grant may have existed for only 12h of the 24h window"}, by: rbac.ByOwn, keeps: true},
		{name: "no time at the first read", states: map[time.Duration]demo{12 * h: {rules: old.rules, role: noTime}}, now: demo{rules: old.rules, role: noTime},
			want: map[string]string{"get pods": "Role demo/grows was first read at 2026-12-01T12:00:00Z, and has no time for its rules in managedFields, so this grant may have existed for only 12h of the 24h window"}, by: rbac.ByRead, keeps: true},
		{name: "created inside the window", states: map[time.Duration]demo{22*h - 5*m: {noRole: true}, 22 * h: {rules: old.rules, role: born(22*h - m)}}, now: demo{rules: old.rules, role: born(22*h - m)},
			want: map[string]string{"get pods": "Role demo/grows was created at 2026-12-01T21:59:00Z, so it existed for only 2h1m of the 24h window"}, by: rbac.ByRead, keeps: true},
		{name: "a rule added since the collector's last read", states: map[time.Duration]demo{23*h + 55*m: old}, now: demo{rules: []rbacv1.PolicyRule{pods, rule("list", "", "configmaps")}}, age: 5 * m,
			want: map[string]string{"list configmaps": "list configmaps is in Role demo/grows since the collector's last read, so it is too new to judge"}, by: rbac.ByReader},
		{name: "a change since a last read longer ago than the gap", states: map[time.Duration]demo{12 * h: old}, now: demo{rules: old.rules, role: at(13*h, "rules")}, age: 12 * h,
			want: map[string]string{"get pods": "Role demo/grows changed after the collector's last read, which is longer ago than 17m, so this grant is too new to judge"}, by: rbac.ByReader, keeps: true},
		{name: "a history dated after the database's time", states: map[time.Duration]demo{24 * h: old}, now: demo{rules: old.rules, role: at(13*h, "rules")}, age: -m,
			want: map[string]string{"get pods": "Role demo/grows changed after the collector's last read, so this grant is too new to judge"}, by: rbac.ByReader, keeps: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := window()
			w.NamedResources = []rbac.NamedResource{{Resource: "configmaps"}}
			stored := collected(tc.states)
			dates := stored.ReadBy(tc.now.snapshot(), stored.CheckedAt.Add(tc.age), tc.age)
			res := Analyze(tc.now.snapshot(), nil, w, Options{Dates: &dates})
			seen := 0
			for _, f := range res.Findings {
				for _, p := range f.Permissions {
					want, isNew := tc.want[p.Verb+" "+p.Resource]
					switch {
					case !isNew && (p.Verdict != rbac.Unused || p.HeldSince != rbac.Date{}):
						t.Errorf("%s %s: %s (%q) %v, want Unused", p.Verb, p.Resource, p.Verdict, p.Reason, p.HeldSince)
					case isNew && (p.Verdict != rbac.Unobservable || !strings.Contains(p.Reason, want) || p.HeldSince.By != tc.by):
						t.Errorf("%s %s: %s (%q) %v, want Unobservable (%q) by %s", p.Verb, p.Resource, p.Verdict, p.Reason, p.HeldSince, want, tc.by)
					}
					if isNew {
						seen++
					}
				}
			}
			if seen != len(tc.want) {
				t.Errorf("%d permissions are too new, want %d", seen, len(tc.want))
			}
			plan := Generate(tc.now.snapshot(), nil, w, Options{Dates: &dates}, []rbac.Subject{res.Findings[0].Grant.Subject})[0]
			if len(plan.Keep) > 0 != tc.keeps {
				t.Errorf("the plan keeps %+v, want a binding kept %v", plan.Keep, tc.keeps)
			}
			carried := ""
			for _, r := range plan.Roles {
				for _, pr := range r.Rules {
					carried += pr.Reason
				}
			}
			for name, want := range tc.want {
				if !tc.keeps && !strings.Contains(carried, want) {
					t.Errorf("the plan does not carry %s with its reason: %q", name, carried)
				}
			}
		})
	}
}

// A subject added to an old binding is in doubt, and the subjects it had are
// judged. Its plan leaves the binding alone.
func TestSubjectAddedToAnOldBinding(t *testing.T) {
	w := window()
	was, joined := demo{rules: []rbacv1.PolicyRule{podsRead}}, demo{rules: []rbacv1.PolicyRule{podsRead}, subjects: []rbacv1.Subject{saSubject("demo", "app"), saSubject("", "late")}}
	stored := collected(map[time.Duration]demo{22*time.Hour - 5*time.Minute: was, 22 * time.Hour: joined})
	for _, tc := range []struct {
		now demo
		age time.Duration
		why string
	}{
		{joined, 0, "ServiceAccount demo/late was first read in RoleBinding demo/grows at 2026-12-01T22:00:00Z, so it held this grant for only 2h of the 24h window"},
		{demo{rules: was.rules, subjects: append(joined.subjects, userSubject("alice"))}, time.Minute, "User alice is in RoleBinding demo/grows since the collector's last read, so it is too new to judge"},
	} {
		dates := stored.ReadBy(tc.now.snapshot(), stored.CheckedAt.Add(tc.age), tc.age)
		res := Analyze(tc.now.snapshot(), nil, w, Options{Dates: &dates})
		late := tc.now.subjects[len(tc.now.subjects)-1].Name
		for _, f := range res.Findings {
			if f.Grant.Subject.Name == "app" && f.Verdict != rbac.Unused {
				t.Errorf("the old subject: %s (%q)", f.Verdict, f.Reason)
			}
			if f.Grant.Subject.Name == late && (f.Verdict != rbac.Unobservable || f.Reason != tc.why) {
				t.Errorf("the new subject: %s (%q), want Unobservable (%q)", f.Verdict, f.Reason, tc.why)
			}
		}
		if len(res.Removals) != 1 || res.Removals[0].WholeBinding || len(res.Removals[0].Subjects) != 1 || res.Removals[0].Subjects[0] != sa("demo", "app") {
			t.Errorf("removals %+v, want the old subject alone", res.Removals)
		}
		plan := Generate(tc.now.snapshot(), nil, w, Options{Dates: &dates}, []rbac.Subject{res.Findings[len(res.Findings)-1].Grant.Subject, sa("demo", "late")})
		if p := plan[1]; len(p.Keep) != 1 || !strings.HasSuffix(p.Keep[0].Why, "pass --idle 168h to judge the last 7 days alone") || len(p.Leave)+len(p.Roles) > 0 {
			t.Errorf("the plan of the new subject: %+v", p)
		}
	}
}

// What a ServiceAccount holds is dated by its birth when that is later than
// what the RBAC tells, also under the name it makes requests by, and with no
// history. Its birth never makes a date older, and no other subject goes by it.
func TestServiceAccountBornInsideTheWindow(t *testing.T) {
	const h, ns = time.Hour, time.Nanosecond
	late := []rbacv1.Subject{saSubject("demo", "late")}
	named := []rbacv1.Subject{userSubject("system:serviceaccount:demo:late")}
	others := []rbacv1.Subject{saSubject("demo", "app"), saSubject("other", "late"), userSubject("late"), {Kind: rbacv1.GroupKind, Name: "system:serviceaccounts:demo"}}
	changed := metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(window().Start.Add(12*h), "subjects")}}
	const born = "ServiceAccount demo/late was created at 2026-12-01T22:00:00Z, so it existed for only 2h of the 24h window"
	const bound = "RoleBinding demo/grows last changed at 2026-12-01T12:00:00Z, maybe in its subjects, so this grant may have existed for only 12h of the 24h window"
	for _, tc := range []struct {
		name string
		d    demo
		born time.Duration
		// want is the reason, "" when the permission reads Unused.
		want string
		by   rbac.DatedBy
	}{
		{"inside the window", demo{subjects: late}, 22 * h, born, rbac.ByLog},
		{"under its username", demo{subjects: named}, 22 * h, born, rbac.ByLog},
		{"at the start of the window", demo{subjects: late}, 0, "so it existed for only 24h of the 24h window", rbac.ByLog},
		{"just before the window", demo{subjects: late}, -ns, "", ""},
		{"after its binding changed", demo{subjects: late, binding: changed}, 22 * h, born, rbac.ByLog},
		{"before its binding changed", demo{subjects: late, binding: changed}, 2 * h, bound, rbac.ByOwn},
		{"other subjects", demo{subjects: others}, 22 * h, "", ""},
	} {
		tc.d.rules = []rbacv1.PolicyRule{podsRead}
		s, w := tc.d.snapshot(), window()
		read := collected(map[time.Duration]demo{-2 * h: tc.d}).ReadBy(s, w.Start.Add(-2*h), 0)
		for from, dates := range map[string]rbac.History{"a history": read, "no history": rbac.OwnDates(s)} {
			t.Run(tc.name+" with "+from, func(t *testing.T) {
				dates.Births = []rbac.Birth{{Namespace: "demo", Name: "early", At: w.Start.Add(-h)}, {Namespace: "demo", Name: "late", At: w.Start.Add(tc.born)}}
				res := Analyze(s, nil, w, Options{Dates: &dates})
				if len(res.Findings) != len(tc.d.subjects) {
					t.Fatalf("findings %+v, want one for each subject", res.Findings)
				}
				for _, f := range res.Findings {
					for _, p := range f.Permissions {
						if tc.want == "" && (p.Verdict != rbac.Unused || p.HeldSince != rbac.Date{}) ||
							tc.want != "" && (p.Verdict != rbac.Unobservable || !strings.Contains(p.Reason, tc.want) || p.HeldSince.By != tc.by) {
							t.Errorf("%s of %s: %s (%q) %v, want %q by %q", p.Verb, f.Grant.Subject, p.Verdict, p.Reason, p.HeldSince, tc.want, tc.by)
						}
					}
				}
				if proposed := len(res.Removals) > 0; proposed != (tc.want == "") {
					t.Errorf("removals %+v", res.Removals)
				}
			})
		}
	}
}

// A new wildcard is to review, with its date as the reason, and an old one
// reads as it does without a history. A rule that is new beside an old
// wildcard is in no list that proposes something, and changes no row of it.
func TestDangerousListsGoByTheDateOfTheTuple(t *testing.T) {
	w := window()
	admin, secrets := rule("*", "*", "*"), rule("get", "", "secrets")
	before, at := 22*time.Hour-5*time.Minute, 22*time.Hour
	analyzed := func(d demo, states map[time.Duration]demo) (Result, string) {
		opts := Options{}
		if states != nil {
			stored := collected(states)
			dates := stored.ReadBy(d.snapshot(), stored.CheckedAt, 0)
			opts.Dates = &dates
		}
		res := Analyze(d.snapshot(), nil, w, opts)
		b, err := json.Marshal(res.Risks)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(b)
	}
	empty, wild, both := demo{}, demo{rules: []rbacv1.PolicyRule{admin}}, demo{rules: []rbacv1.PolicyRule{admin, secrets}}

	res, _ := analyzed(wild, map[time.Duration]demo{before: empty, at: wild})
	if r := res.Risks; len(r.Remove)+len(r.Narrow) > 0 || len(r.Review) != 1 || !strings.Contains(r.Review[0].Why, "* *.* was first read in Role demo/grows at 2026-12-01T22:00:00Z, so it was held for only 2h of the 24h window") {
		t.Errorf("a new wildcard: %+v, want one row to review with its date", r)
	}

	_, plain := analyzed(wild, nil)
	res, dated := analyzed(wild, map[time.Duration]demo{-time.Hour: wild, -time.Hour + 5*time.Minute: wild})
	if len(res.Risks.Narrow) != 1 || dated != plain {
		t.Errorf("an old wildcard\n got %s\nwant %s", dated, plain)
	}

	res, _ = analyzed(both, map[time.Duration]demo{before: wild, at: both})
	r := res.Risks
	ofRule := func(rows []rbac.RiskRow, i int) (out []rbac.RiskRow) {
		for _, row := range rows {
			if row.RuleIndex == i {
				out = append(out, row)
			}
		}
		return out
	}
	alone, _ := analyzed(wild, nil)
	if !reflect.DeepEqual(ofRule(r.Narrow, 0), alone.Risks.Narrow) || !reflect.DeepEqual(ofRule(r.Review, 0), alone.Risks.Review) || !reflect.DeepEqual(ofRule(r.Remove, 0), alone.Risks.Remove) {
		t.Errorf("a new rule changed the rows of the old wildcard\n got %+v\nwant %+v", r, alone.Risks)
	}
	if len(ofRule(r.Remove, 1))+len(ofRule(r.Narrow, 1)) > 0 || len(ofRule(r.Review, 1)) != 1 {
		t.Errorf("the new rule: %+v, want it to review alone", r)
	}
}

package ui

import (
	"fmt"
	"math/rand"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

func appSA(name string) rbac.Subject {
	return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "app", Name: name}
}

// verdictInputs are length of a log over a cluster with one account for each
// way its page could mislead: what the account holds is in its name.
func verdictInputs(length time.Duration) Inputs {
	var s rbac.Snapshot
	managed := map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true"}
	rule := func(group, resource string, names []string, verbs ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, ResourceNames: names, Verbs: verbs}
	}
	bind := func(sa, name string, bindingManaged bool, rules ...rbacv1.PolicyRule) {
		meta := metav1.ObjectMeta{Namespace: "app", Name: name}
		s.Roles = append(s.Roles, rbacv1.Role{ObjectMeta: meta, Rules: rules})
		if bindingManaged {
			meta.Annotations = managed
		}
		s.RoleBindings = append(s.RoleBindings, rbacv1.RoleBinding{ObjectMeta: meta, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "app", Name: sa}}})
	}
	wide := func(sa, name string, rules ...rbacv1.PolicyRule) {
		meta := metav1.ObjectMeta{Name: name}
		s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: meta, Rules: rules})
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, rbacv1.ClusterRoleBinding{ObjectMeta: meta, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "app", Name: sa}}})
	}
	bind("names", "names", false, rule("", "secrets", []string{"tls-cert"}, "get"), rule("", "secrets", []string{"admin-key"}, "get", "update"), rule("", "secrets", nil, "create"))
	bind("verbs", "verbs", false, rule("apps", "deployments", nil, "get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"))
	bind("twice", "small", false, rule("", "configmaps", nil, "get", "update"), rule("", "services", nil, "get", "list"))
	bind("twice", "large", false, rule("", "configmaps", nil, "get", "list", "watch"))
	bind("restored", "restored", true, rule("", "secrets", nil, "get", "list"))
	bind("half", "half-restored", true, rule("", "services", nil, "get", "list"))
	bind("half", "half-own", false, rule("", "endpoints", nil, "get"))
	bind("kept", "kept", false, rule("", "secrets", nil, "list"), rule("", "pods", nil, "get"))
	bind("review", "review", false, rule("apps", "deployments", nil, "create", "patch"), rule("", "secrets", nil, "list"))
	bind("wild", "wild", false, rule("*", "*", nil, "*"))
	wide("confined", "confined", rule("", "configmaps", nil, "get", "list"))
	wide("everywhere", "everywhere", rule("", "configmaps", nil, "get", "list"))

	in := Inputs{Cluster: "kind", At: t0, Snapshot: rbactest.Dated(s), Workloads: rbac.Workloads{Read: true},
		Exceptions: []rbac.Exception{{ID: "kept", Cluster: "kind", Target: rbac.Target{Subject: appSA("kept"), Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "app", Name: "kept"},
			Role: rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "app", Name: "kept"}, Scope: rbac.BindingScope()}}}}
	used := func(sa, verb, resource, ns, name string) {
		u := use(appSA(sa), verb, resource, ns)
		u.Name = name
		if group, r, ok := strings.Cut(resource, "/"); ok {
			u.APIGroup, u.Resource = group, r
		}
		in.Usage = append(in.Usage, u)
	}
	used("names", "get", "secrets", "app", "tls-cert")
	for _, verb := range []string{"get", "list", "patch"} {
		used("verbs", verb, "apps/deployments", "app", "")
	}
	used("twice", "get", "configmaps", "app", "")
	used("twice", "list", "configmaps", "app", "")
	used("twice", "watch", "configmaps", "app", "")
	used("twice", "get", "services", "app", "")
	used("kept", "get", "pods", "app", "")
	used("review", "patch", "apps/deployments", "app", "")
	used("wild", "get", "pods", "app", "")
	used("confined", "get", "configmaps", "payments", "")
	used("confined", "list", "configmaps", "payments", "")
	used("everywhere", "get", "configmaps", "payments", "")
	used("everywhere", "get", "configmaps", "", "")
	used("everywhere", "list", "configmaps", "", "")
	in.Window = rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0.Add(-length), End: t0, EventsSeen: 20, EventsCounted: 20,
		NamedResources: []rbac.NamedResource{{Resource: "secrets"}}})
	return in
}

// textJS turns the page's HTML into its words.
const textJS = `const text = h => h.replace(/<(p|li|h\d|section)\b/g, ' <$1').replace(/<[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[e]).replace(/\s+/g, ' ').trim();
`

type panelSays struct {
	Lede, Span, Counts, Text, Generate string
	Tags                               []string
}

// panels draws the panel of each account at the threshold idle.
func panels(t *testing.T, view View, idle string) map[string]panelSays {
	t.Helper()
	got := map[string]panelSays{}
	runModel(t, view, panelJS(t)+textJS+fmt.Sprintf(`const m = M.buildModel(view, %q);
out(Object.fromEntries(m.nodes.map(n => {
  const panel = {};
  P.drawPanel(panel, n, m);
  const h = panel.innerHTML, part = re => text((re.exec(h) || ['', ''])[1]);
  return [n.name, { Lede: part(/<p class="lede">(.*?)<\/p>/), Span: part(/<p class="span">(.*?)<\/p>/), Counts: part(/<div class="counts">(.*?)<\/div>/), Text: text(h),
    Generate: (/<button[^>]*data-plan[^>]*>/.exec(h) || [''])[0], Tags: [...h.matchAll(/<span class="tag [^>]*>(.*?)<\/span>/g)].map(x => text(x[1])) }];
})));`, idle), &got)
	return got
}

// The first lines of a panel say what an account uses and what of it can go,
// and hide nothing that changes what its reader does: a binding Kubernetes
// restores, a redundant rule, a grant a plan would narrow, a danger to review.
func TestPanelLede(t *testing.T) {
	got := panels(t, verdictInputs(14*day).View(7*day), "7d")
	for name, want := range map[string]string{
		"names":      "Uses 1 of 4 granted permissions in the last week. 2 rules can go. 1 dangerous grant to remove: see Dangerous below.",
		"verbs":      "Uses 3 of 8 granted permissions in the last week. 1 rule can be narrowed. 1 dangerous grant to remove and 1 to review: see Dangerous below.",
		"twice":      "Uses 5 of 7 granted permissions in the last week. 1 rule can be narrowed, 1 is redundant.",
		"restored":   "Uses none of its 2 granted permissions in the last week. Kubernetes manages its binding and restores it, so it stays, and 1 rule can go from its role instead. 1 dangerous grant to remove: see Dangerous below.",
		"half":       "Uses none of its 3 granted permissions in the last week. 1 of its 2 bindings is a removal candidate. Kubernetes manages the other and restores it, so it stays, and 1 rule can go from its role instead.",
		"kept":       "Uses 1 of 2 granted permissions in the last week. Nothing to trim. 1 dangerous grant excepted: see Dangerous below. 1 unused permission is excepted and stays.",
		"review":     "Uses 1 of 3 granted permissions in the last week. 1 rule can go. 1 dangerous grant to remove and 1 to review: see Dangerous below.",
		"confined":   "Uses all 2 granted permissions in the last week. Nothing unused. Its cluster-wide grant can be narrowed to 1 namespace, payments: see Generate roles.",
		"everywhere": "Uses all 2 granted permissions in the last week. Nothing to trim.",
	} {
		if got[name].Lede != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got[name].Lede, want)
		}
	}
}

// A view that is held, and one whose threshold is longer than its log, judged
// nothing unused. Its panels say that and for how long, and never that there
// is nothing to trim, that the log cannot show it, or what to narrow.
func TestPanelSaysWhatIsNotJudged(t *testing.T) {
	in := verdictInputs(14 * day)
	held := func(stale bool) *Held {
		return &Held{RBACReadAt: t0, WindowEnd: t0, Reasons: []string{"why"}, StaleRBAC: stale}
	}
	for _, c := range []struct {
		name, idle, unjudged string
		view                 View
	}{
		{"stale", "7d", "not judged while RBAC is stale", in.view(7*day, held(true))},
		{"lag", "7d", "not judged while the audit log lags", in.view(7*day, held(false))},
		{"short", "30d", "not judged until the log covers 1 month", in.View(30 * day)},
	} {
		got := panels(t, c.view, c.idle)
		for name, p := range got {
			if name == "everywhere" || name == "confined" || name == "kept" && c.view.Held != nil {
				continue // it used all it holds, or an exception keeps the rest
			}
			if !strings.Contains(p.Lede, c.unjudged) {
				t.Errorf("%s, %s: %q does not say %q", c.name, name, p.Lede, c.unjudged)
			}
			for _, no := range []string{"Nothing to trim", "Narrow it", "List only", "can go", "can be narrowed", "removal candidate", "cannot show the other"} {
				if strings.Contains(p.Lede, no) {
					t.Errorf("%s, %s: %q says %q", c.name, name, p.Lede, no)
				}
			}
			if strings.Contains(p.Counts, "unused") || strings.Contains(p.Counts, "unobservable") || slices.Contains(p.Tags, "Unobservable") {
				t.Errorf("%s, %s: counts %q, tags %q", c.name, name, p.Counts, p.Tags)
			}
		}
		if r := got["review"]; !slices.Contains(r.Tags, "Not judged") || !strings.Contains(r.Text, "Keep. It is "+c.unjudged) || !strings.Contains(r.Lede, "2 dangerous grants to review") {
			t.Errorf("%s: review reads %+v", c.name, r)
		}
		// the server refuses a held plan with 409; one for a threshold longer than the log says why in its dialog
		if off := strings.Contains(got["review"].Generate, "disabled"); off != (c.view.Held != nil) {
			t.Errorf("%s: Generate roles is %s", c.name, got["review"].Generate)
		}
	}
	if p := panels(t, in.view(7*day, held(true)), "7d")["everywhere"]; p.Lede != "Uses all 2 granted permissions in the last week. Nothing is proposed while RBAC is stale." {
		t.Errorf("all used, stale: %q", p.Lede)
	}
}

// The line under the lede compares the threshold with the log: a longer one
// judges nothing yet, and one exactly as long is not called longer.
func TestPanelComparesTheThresholdWithTheLog(t *testing.T) {
	for _, c := range []struct {
		log, idle time.Duration
		name      string
		want      string
	}{
		{14 * day, 7 * day, "7d", "Counted as used only if used in the last week of 14 days of audit log."},
		{14 * day, 30 * day, "30d", "Observed over 14 days of audit log, less than the 1 month threshold: unused permissions are held until the log covers it."},
		{7 * day, 7 * day, "7d", "Observed over 7 days of audit log, as long as the 1 week threshold, so any request in it counts as use."},
		{14 * day, 0, "", "Observed over 14 days of audit log."},
	} {
		if got := panels(t, verdictInputs(c.log).View(c.idle), c.name)["review"].Span; got != c.want {
			t.Errorf("%s of a log of %s: %q, want %q", c.name, c.log, got, c.want)
		}
	}
}

// A redundant rule goes whole or stays whole: the copy of a role's narrowed
// rules keeps it as it is and says so, and no count calls it one to narrow.
func TestRedundantRuleIsNotNarrowed(t *testing.T) {
	view := verdictInputs(14 * day).View(0)
	var actions map[string]int
	runModel(t, view, `out(M.buildModel(view, '').nodes.find(n => n.name === 'twice').actions);`, &actions)
	if actions["redundant"] != 1 || actions["narrow"] != 1 || actions["remove"] != 0 {
		t.Errorf("actions %v, want 1 redundant and 1 to narrow", actions)
	}
	copies := panelCopies(t, view)["app/twice"].Copies
	i := slices.IndexFunc(copies, func(c string) bool { return strings.Contains(c, "patch role/small") })
	if i < 0 || !strings.Contains(copies[i], "# Redundant, and kept here as it is: rule 0.") || !strings.Contains(copies[i], `verbs: ["get", "update"]`) || strings.Contains(copies[i], `"list"`) {
		t.Errorf("copies %q, want rule 0 whole and rule 1 narrowed", copies)
	}
}

// What a plan takes away that the log could not show is a warning over its
// YAML, and not only a comment in it.
func TestPlanDialogWarns(t *testing.T) {
	in := verdictInputs(14 * day)
	s, _ := newServer(auth.None{}, static(in))
	plan := func(name string) string {
		w := get(s.Handler(), planURL(appSA(name).String(), "7d"))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		return w.Body.String()
	}
	got := map[string]string{}
	runModel(t, map[string]any{"view": in.View(7 * day), "plans": map[string]string{"confined": plan("confined"), "everywhere": plan("everywhere")}}, panelJS(t)+textJS+`const m = M.buildModel(view.view, '7d');
out(Object.fromEntries(Object.entries(view.plans).map(([name, yaml]) => {
  const h = P.planHtml(m.nodes.find(n => n.name === name), m, { yaml, file: 'f.yaml', url: 'blob:x' });
  return [name, h.includes('class="warn"') ? text(h.slice(h.indexOf('<div class="warn"'), h.indexOf('<pre'))) : ''];
})));`, &got)
	if w := got["confined"]; !strings.HasPrefix(w, "Check before you apply it") || !strings.Contains(w, "only in the 1 where it was used, payments: in any other, such as one created later, it is refused") {
		t.Errorf("confined: the dialog warns %q", w)
	}
	if got["everywhere"] != "" {
		t.Errorf("everywhere, which loses nothing: %q", got["everywhere"])
	}
}

// A binding the view calls confined to some namespaces is one a plan leaves
// for Roles there, with a note that other namespaces are refused; and no plan
// has that note for an account the view says nothing of.
func TestConfinedGrantsAreWhatPlansNarrow(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	narrowed, kept, partly := 0, 0, 0
	for i := range 40 {
		in := madeUp(rnd)
		idle := idlePresets[defaultIdle(in.Window)]
		usage, _, window := analyze.Recent(in.Usage, in.Window, idle)
		bySubject := map[rbac.Subject][]analyze.Confined{}
		for _, c := range in.View(idle).Confined {
			bySubject[c.Subject] = append(bySubject[c.Subject], c)
			if c.Partly {
				partly++
			}
		}
		for _, p := range analyze.Generate(in.Snapshot, usage, window, analyze.Options{Exceptions: in.Exceptions, Idle: idle, Workloads: in.Workloads}, nil) {
			noted := slices.IndexFunc(p.Notes, func(s string) bool {
				return strings.Contains(s, " allows in every namespace, the new Roles allow only in")
			})
			confined := bySubject[p.Subject]
			delete(bySubject, p.Subject)
			if (noted >= 0) != (len(confined) > 0) {
				t.Errorf("cluster %d: %s: the view confines %+v, the plan notes %q", i, p.Subject, confined, p.Notes)
				continue
			}
			if noted < 0 {
				kept++
				continue
			}
			narrowed++
			for _, c := range confined {
				if !slices.ContainsFunc(p.Leave, func(l rbac.Leave) bool { return l.Binding == c.Binding }) || !strings.Contains(p.Notes[noted], strings.Join(c.Namespaces, ", ")) {
					t.Errorf("cluster %d: %s: %+v, the plan leaves %+v and notes %q", i, p.Subject, c, p.Leave, p.Notes)
				}
				wide := len(p.Roles) > 0 && p.Roles[0].Namespace == ""
				if c.Partly && !wide || !wide && slices.ContainsFunc(confined, func(c analyze.Confined) bool { return c.Partly }) {
					t.Errorf("cluster %d: %s: %+v is narrowed in part, and the plan has no ClusterRole", i, p.Subject, c)
				}
			}
		}
		if len(bySubject) > 0 {
			t.Errorf("cluster %d: no plan for %v", i, bySubject)
		}
	}
	if narrowed == 0 || kept == 0 || partly == 0 {
		t.Errorf("%d plans narrow, %d do not, %d bindings in part: want each", narrowed, kept, partly)
	}
}

// screenJS imports chain.js and map.js with just enough of a page to draw
// them, as C and D. chainOf returns what the chain of node says in a window W
// wide: its rows, each with its chips, and its card's totals.
func screenJS(t *testing.T) string {
	t.Helper()
	return `const el = () => ({ classList: { add() {}, remove() {}, toggle() {} }, style: {}, innerHTML: '', contains: () => false, querySelectorAll: () => [], getBoundingClientRect: () => ({}), addEventListener() {} });
const on = () => Object.assign(el(), { ownerSVGElement: el() });
globalThis.document = { createElement: () => ({ getContext: () => ({ measureText: s => ({ width: s.length * 6.6 }) }) }), documentElement: {}, activeElement: null };
globalThis.getComputedStyle = () => ({ getPropertyValue: () => '468px' });
globalThis.requestAnimationFrame = globalThis.cancelAnimationFrame = () => 0;
const C = await import(` + moduleURL(t, "chain.js") + `), D = await import(` + moduleURL(t, "map.js") + `), { layout } = await import(` + moduleURL(t, "layout.js") + `);
` + textJS + `const chainOf = (m, name, W, pinned = false) => {
  globalThis.innerWidth = W;
  const n = m.nodes.find(x => x.name === name), L = layout(m.nodes, { ns: n.ns, W, H: 900 }), chainEl = on();
  C.drawChain({ mapEl: on(), chainEl }, n, L, pinned, { unusedLabel: m.unusedLabel, unjudged: m.unjudged, catalogue: m.report.risks.catalogue });
  const rows = chainEl.innerHTML.split('<text class="res').slice(1).map(h => ({
    label: text('<' + h.slice(0, h.indexOf('</text>')).replace(/<title>.*?<\/title>/, '')), full: (/^[^>]*><title>(.*?)<\/title>/.exec(h) || ['', ''])[1],
    chips: [...h.matchAll(/<g class="c ([^"]*)"[^>]*>(?:<title>([^<]*)<\/title>)?.*?<text x="([\d.]+)"[^>]*>(.*?)<\/text>/g)].map(([, cls, title = '', x, s]) => ({ cls, title, x: +x, text: text(s) })) }));
  return { rows, sums: [...chainEl.innerHTML.matchAll(/<text class="sum"[^>]*>(.*?)<\/text>/g)].map(x => text(x[1])), more: [...chainEl.innerHTML.matchAll(/<text class="(more[^"]*)"[^>]*>(.*?)<\/text>/g)].map(x => x[1] + ': ' + x[2]) };
};
`
}

// Rules that name different objects, or that read differently, never share a
// chip of the chain: a used permission would hide an unused one, and an unused
// one what the log cannot show.
func TestChainRowsHideNoVerdict(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `const p = (verb, verdict, more) => ({ verb, apiGroup: '', resource: 'secrets', verdict, ...more }), high = { risk: { level: 'High', id: 'read-secrets' } };
const binding = { binding: { kind: 'RoleBinding', name: 'b' }, role: { kind: 'Role', name: 'r' }, rules: [
  { rule: { resourceNames: ['tls'] }, permissions: [p('get', 'Used', { count: 5 })] },
  { rule: { resourceNames: ['b', 'a'] }, permissions: [p('get', 'Unused', high), p('update', 'Used', { count: 1 })] },
  { rule: { resourceNames: ['a', 'b'] }, permissions: [p('update', 'Used', { count: 2 })] },
  { rule: {}, permissions: [p('get', 'Unused', high), p('list', 'Used', { count: 1 })] },
  { rule: {}, permissions: [p('get', 'Unobservable', high), p('list', 'Excepted', { exception: 'e', ...high })] },
  { rule: {}, permissions: [p('get', 'SomethingNew')] } ] };
out(M.groupRows(binding).map(r => [r.only ? '[' + r.only + ']' : '-', ...r.verbs.map(v => v.verb + ':' + v.verdict + (v.count ? v.count : '') + (v.danger ? '!' : '') + (v.risky ? '?' : '') + v.refs.map(x => '@' + x.join('.')).join(''))].join(' ')));`, &got)
	want := []string{"[tls] get:Used5", "[a,b] get:Unused!@1.0 update:Used3", "- get:Unused!@3.0 list:Used1", "- get:Unobservable? list:Excepted?", "- get:SomethingNew"}
	if !slices.Equal(got, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The chain names the objects a rule is limited to, shows every unused or
// dangerous verb where there is room, and puts the look of the worst verb it hides on the
// count of them, past the last column.
func TestChainShowsWhatIsUnused(t *testing.T) {
	type chip struct {
		Cls, Title, Text string
		X                float64
	}
	type row struct {
		Label, Full string
		Chips       []chip
	}
	type chain struct {
		Rows       []row
		Sums, More []string
	}
	var got struct {
		Names  chain
		Widths map[string]chain
		Held   chain
		Hidden []chain
	}
	view := verdictInputs(14 * day).View(7 * day)
	stale := verdictInputs(14*day).view(7*day, &Held{RBACReadAt: t0, WindowEnd: t0, Reasons: []string{"why"}, StaleRBAC: true})
	runModel(t, []View{view, stale}, screenJS(t)+`const m = M.buildModel(view[0], '7d'), widths = {};
for (let W = 400; W <= 2000; W += 100) for (const pinned of [false, true]) widths[W + (pinned ? ' pinned' : '')] = chainOf(m, 'verbs', W, pinned);
// a role with more rows than the chain shows, the last of them unused and dangerous
const many = m.nodes.find(n => n.name === 'names'), rule = (resource, verdict, risk) => ({ ruleIndex: 0, rule: {}, permissions: [{ verb: 'get', apiGroup: resource, resource, verdict, count: 1, risk }] });
const hidden = (verdict, level) => ({ ...m, nodes: m.nodes.map(n => n !== many ? n : { ...n, subject: { ...n.subject, bindings: [{ ...n.subject.bindings[0], rules: [...Array(30).keys()].map(i => rule('r' + i, 'Used')).concat(rule('last', verdict, { level, id: 'exec' })) }] } }) });
out({ names: chainOf(m, 'names', 1600), widths, held: chainOf(M.buildModel(view[1], '7d'), 'verbs', 1600), 
  hidden: [['Unused', 'High'], ['Unobservable', 'High'], ['Excepted', 'Critical'], ['Unobservable', 'Medium'], ['Used', 'High']].map(how => chainOf(hidden(...how), 'names', 1600)) });`, &got)

	var labels []string
	for _, r := range got.Names.Rows {
		s := r.Label + ":"
		for _, c := range r.Chips {
			s += " " + c.Cls + "=" + c.Text
		}
		labels = append(labels, s)
	}
	if want := []string{"secrets [tls-cert]: used=get2", "secrets [admin-key]: unused=get unused=update", "secrets: unused=create"}; !slices.Equal(labels, want) {
		t.Errorf("rows %q, want %q", labels, want)
	}

	capped, whole := 0, 0
	for width, c := range got.Widths {
		if len(c.Rows) == 0 {
			if !strings.HasSuffix(width, "pinned") {
				t.Errorf("%s: no chain", width)
			}
			continue
		}
		unused, last, rest := 0, 0., chip{}
		for _, ch := range c.Rows[0].Chips {
			switch {
			case strings.HasPrefix(ch.Cls, "rest"):
				rest = ch
			case strings.HasPrefix(ch.Cls, "unused"):
				unused++
				fallthrough
			default:
				last = max(last, ch.X)
			}
		}
		// watch, update, delete and deletecollection, and create, which the log cannot judge but is dangerous
		switch {
		case unused == 4 && !strings.Contains(rest.Title, "create"):
			whole++
			if rest.Text != "" && (rest.Cls != "rest" || rest.Title != "get, list, patch: used") {
				t.Errorf("%s: %+v hides used verbs only", width, rest)
			}
		case unused == 4 && strings.Contains(rest.Cls, "review") && strings.Contains(rest.Title, "create: unobservable, dangerous"):
			capped++
		case !strings.Contains(rest.Cls, "unused") || !strings.Contains(rest.Title, ": unused"):
			t.Errorf("%s: %d unused verbs shown, and the rest is %+v", width, unused, rest)
		default:
			capped++
		}
		if rest.Text != "" && rest.X <= last {
			t.Errorf("%s: the count of hidden verbs at %.0f, a verb at %.0f", width, rest.X, last)
		}
	}
	if capped == 0 || whole == 0 || len(got.Widths["1600"].Rows) == 0 {
		t.Errorf("%d windows show every unused verb, %d hide some: want both", whole, capped)
	}
	if want := []string{"3 used", "5 not judged"}; !slices.Equal(got.Held.Sums, want) {
		t.Errorf("a held chain's totals %q, want %q", got.Held.Sums, want)
	}
	for i, cls := range []string{"more unused danger", "more review", "more kept", "more", "more"} {
		if more := got.Hidden[i].More; len(more) != 1 || !strings.HasPrefix(more[0], cls+": +") {
			t.Errorf("rows left to the panel, the last of them dangerous: %q, want %q", more, cls)
		}
	}
}

// The map marks an account whose every danger is excepted with a mark of its
// own, and says of a ring without a verdict that there is none.
func TestMapSaysWhatIsKeptAndWhatIsNotJudged(t *testing.T) {
	in := verdictInputs(14 * day)
	var got map[string]map[string]string
	runModel(t, []View{in.View(7 * day), in.view(7*day, &Held{RBACReadAt: t0, WindowEnd: t0, Reasons: []string{"why"}})}, screenJS(t)+`
out(Object.fromEntries(['judged', 'held'].map((state, i) => {
  const m = M.buildModel(view[i], '7d'), mapEl = on();
  D.drawMap(mapEl, layout(m.nodes, { W: 1600, H: 900 }), m.unjudged);
  return [state, Object.fromEntries([...mapEl.innerHTML.matchAll(/<g class="node.*?data-id="app\/(\w+)".*?aria-label="([^"]*)"(.*?)(?=<g class="node|$)/g)].map(([, name, said, h]) =>
    [name, said.replace(/^.*no running pod, /, '') + (h.includes('mark danger-kept') ? ' (kept)' : h.includes('mark danger"') ? ' (danger)' : '')]))];
})));`, &got)
	for state, want := range map[string]map[string]string{
		"judged": {"kept": "0 of 2 permissions unused, dangerous access kept by an exception (kept)", "review": "1 of 3 permissions unused, dangerous access (danger)", "confined": "0 of 2 permissions unused"},
		"held": {"kept": "2 permissions, what is unused not judged while the audit log lags, dangerous access kept by an exception (kept)",
			"review": "3 permissions, what is unused not judged while the audit log lags, dangerous access (danger)"},
	} {
		for name, said := range want {
			if got[state][name] != said {
				t.Errorf("%s, %s: %q, want %q", state, name, got[state][name], said)
			}
		}
	}
}

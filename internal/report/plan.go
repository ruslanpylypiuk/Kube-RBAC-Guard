package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Plans is what generate writes: the window the plans read and, per
// identity, the plan and the steps that carry it out.
type Plans struct {
	Window rbac.Window `json:"window"`
	// IdleSeconds is the idle threshold, as in Report.
	IdleSeconds int64 `json:"idleSeconds,omitempty"`
	// File is where the steps' kubectl apply reads the YAML output from.
	File  string      `json:"file"`
	Plans []PlanSteps `json:"plans"`
}

type PlanSteps struct {
	rbac.Plan
	Steps []Step `json:"steps"`
}

// Step is one thing to do, in order, and the commands that do it. When a
// name a command would hold has a control character or a line separator,
// the step has no commands: it is done by hand.
type Step struct {
	Do       string   `json:"do"`
	Commands []string `json:"commands,omitempty"`
}

const byHand = "Nothing to copy: a name here has control characters, such as a line break; do this by hand."

// BuildPlans adds to each plan, made from w at the idle threshold idle, the
// steps that carry it out, with file as where kubectl apply reads the YAML
// output from.
func BuildPlans(w rbac.Window, idle time.Duration, plans []rbac.Plan, file string) Plans {
	out := Plans{Window: w, IdleSeconds: int64(idle / time.Second), File: file, Plans: []PlanSteps{}}
	for _, p := range plans {
		out.Plans = append(out.Plans, PlanSteps{Plan: p, Steps: steps(p, file)})
	}
	return out
}

func WritePlansJSON(w io.Writer, ps Plans) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(ps)
}

// steps are the commands that move the identity to its plan: create first,
// check, take it out of the old bindings, check again, and only then
// delete the bindings that bind no one, with the way back in between.
func steps(p rbac.Plan, file string) []Step {
	out := []Step{}
	if p.Skipped != "" {
		return out
	}
	selector := " -l " + sh(rbac.PlanLabel+"="+p.Name)
	if len(p.Roles) > 0 {
		out = append(out,
			step("Create its roles and bindings. They grant nothing it does not hold now.",
				"kubectl apply -f "+sh(file)+selector),
			step("Check that the bindings exist and name it.",
				"kubectl get clusterrolebindings,rolebindings -A"+selector+" -o wide"))
	}
	if len(p.Leave) == 0 {
		return out
	}
	var take, back, drop []string
	namespaces := map[string]bool{}
	for _, r := range p.Roles {
		namespaces[r.Namespace] = true
	}
	for _, l := range p.Leave {
		namespaces[l.Binding.Namespace] = true
		t, b := patches(l)
		take = append(take, "kubectl patch "+ref(l.Binding)+" --type=json -p "+sh(t))
		back = append(back, "kubectl patch "+ref(l.Binding)+" --type=json -p "+sh(b))
		if l.Delete {
			drop = append(drop, "kubectl delete "+ref(l.Binding))
		}
	}
	var canI []string
	as := "kubectl auth can-i --list --as=" + sh(p.Subject.Username())
	for _, ns := range slices.Sorted(maps.Keys(namespaces)) {
		if ns != "" {
			canI = append(canI, as+" -n "+sh(ns))
		}
	}
	if len(canI) == 0 {
		canI = []string{as}
	}
	out = append(out,
		step("Take it out of the bindings it leaves. Each patch first tests the entry at its index, "+
			"so a binding changed since the snapshot is refused, not edited blind.", take...),
		step("Check what it can do now, where it works.", canI...),
		step("If a request it needs is refused, put it back.", back...))
	if len(drop) > 0 {
		out = append(out, step("Once it works as before, delete the bindings it left, which now bind no one.", drop...))
	}
	return out
}

func step(do string, commands ...string) Step {
	if slices.ContainsFunc(commands, func(c string) bool { return strings.ContainsFunc(c, unsafeRune) }) {
		return Step{Do: do + " " + byHand}
	}
	return Step{Do: do, Commands: commands}
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// patches are the JSON patches that take a binding's entries out, each
// tested first and removed from the last, and that put them back.
func patches(l rbac.Leave) (take, back string) {
	var tests, removes, adds []patchOp
	var list []rbacv1.Subject
	for _, e := range l.Entries {
		path := fmt.Sprintf("/subjects/%d", e.Index)
		tests = append(tests, patchOp{Op: "test", Path: path, Value: e.Subject})
		removes = append([]patchOp{{Op: "remove", Path: path}}, removes...)
		adds = append(adds, patchOp{Op: "add", Path: path, Value: e.Subject})
		list = append(list, e.Subject)
	}
	if l.Delete {
		// A binding of no one is served without subjects, so there is no list to
		// add to. The test refuses one that binds someone else by now.
		adds = []patchOp{{Op: "test", Path: "/subjects", Value: json.RawMessage("null")}, {Op: "add", Path: "/subjects", Value: list}}
	}
	t, _ := json.Marshal(append(tests, removes...))
	b, _ := json.Marshal(adds)
	return string(t), string(b)
}

// ref is a binding as a command names it: kind/name, so that a name such as
// --all is no flag, and its namespace.
func ref(b rbac.ObjectRef) string {
	s := sh(strings.ToLower(b.Kind) + "/" + b.Name)
	if b.Namespace != "" {
		s += " -n " + sh(b.Namespace)
	}
	return s
}

var shellSafe = regexp.MustCompile(`^[\w.:@+,/-]+$`)

// sh quotes s for a POSIX shell, as the web UI does.
func sh(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// unsafeRune is a character that would end a line of a shell command or a
// YAML comment: a control character, among them U+0085, which YAML reads
// as a line break, or U+2028 and U+2029.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}

// WritePlansYAML writes the plans as YAML kubectl applies: per plan, its
// diff and steps as comments, then the roles and bindings it creates. Every
// value is double-quoted with everything but printable ASCII escaped, and
// every comment has its control characters escaped, so that no name can
// end a line, start a document or become a field.
func WritePlansYAML(w io.Writer, ps Plans) error {
	var b yamlWriter
	made := 0
	for _, p := range ps.Plans {
		if p.Skipped == "" {
			made++
		}
	}
	idle := ""
	if ps.IdleSeconds > 0 {
		idle = ", at an idle threshold of " + analyze.Short(time.Duration(ps.IdleSeconds)*time.Second)
	}
	b.comment(fmt.Sprintf("kuberbacguard generate: %d plan(s) for cluster %s, from requests between %s and %s%s.",
		made, ps.Window.Cluster, stamp(ps.Window.Start), stamp(ps.Window.End), idle))
	b.comment("Each plan moves one identity to roles of its own that grant what it used, and what the log cannot show it")
	b.comment("does not need, and nothing it does not hold now. Follow its steps in order: they read this output as " + ps.File + ".")
	if len(ps.Plans) == 0 {
		b.comment("No identity has a permission to take away.")
	}
	for _, p := range ps.Plans {
		b.plan(p)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

type yamlWriter struct{ strings.Builder }

func (b *yamlWriter) comment(text string) {
	text = strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return '\uFFFD'
		}
		return r
	}, text)
	b.WriteString(strings.TrimRight("# "+text, " ") + "\n")
}

func (b *yamlWriter) plan(p PlanSteps) {
	b.comment("")
	if p.Skipped != "" {
		b.comment(fmt.Sprintf("== %s: no plan. %s.", show(p.Subject.String()), p.Skipped))
		return
	}
	b.comment(fmt.Sprintf("== %s: %s", show(p.Subject.String()), p.Name))
	var creates []string
	for _, r := range p.Roles {
		where, kinds := "", "ClusterRole and ClusterRoleBinding"
		if r.Namespace != "" {
			where, kinds = " in "+show(r.Namespace), "Role and RoleBinding"
		}
		creates = append(creates, fmt.Sprintf("%s%s (%s)", kinds, where, plural(len(r.Rules), "rule")))
	}
	if len(creates) == 0 {
		creates = []string{"nothing: it needs no permission of the bindings it leaves"}
	}
	b.comment("Creates " + strings.Join(creates, "; ") + ".")
	listOf(b, "Leaves", p.Leave, func(l rbac.Leave) string {
		var at []string
		for _, e := range l.Entries {
			at = append(at, fmt.Sprint(e.Index))
		}
		s := fmt.Sprintf("%s (%s): subjects[%s]", showRef(l.Binding), showRef(l.Role), strings.Join(at, ","))
		if l.Delete {
			s += "; deleted at the end, as it binds no one else"
		}
		return s
	})
	listOf(b, "Keeps", p.Keep, func(k rbac.Kept) string {
		through := ""
		if k.Subject.Kind == rbac.KindGroup {
			through = " through " + show(k.Subject.String())
		}
		return fmt.Sprintf("%s (%s)%s: %s", showRef(k.Binding), showRef(k.Role), through, k.Why)
	})
	same := func(s string) string { return s }
	listOf(b, "Drops, never used", changes(p.Dropped), same)
	listOf(b, "Narrows, kept only in part", changes(p.Narrowed), same)
	listOf(b, "Notes", p.Notes, same)
	if len(p.Steps) > 0 {
		b.comment("Steps:")
	}
	for i, s := range p.Steps {
		b.comment(fmt.Sprintf("  %d. %s", i+1, s.Do))
		for _, c := range s.Commands {
			b.comment("       " + c)
		}
	}
	b.objects(p.Plan)
}

func listOf[T any](b *yamlWriter, title string, items []T, line func(T) string) {
	if len(items) == 0 {
		return
	}
	b.comment(title + ":")
	for _, it := range items {
		b.comment("  " + line(it))
	}
}

// changes are the dropped or narrowed permissions, a line per rule, with
// the verbs of each resource together.
func changes(cs []rbac.Change) []string {
	var lines []string
	var at rbac.GrantRef
	var targets []string
	verbs := map[string][]string{}
	flush := func() {
		if len(targets) == 0 {
			return
		}
		var parts []string
		for _, t := range targets {
			parts = append(parts, values(verbs[t])+" "+t)
		}
		lines = append(lines, fmt.Sprintf("%s → %s rule %d: %s", showRef(at.Binding), showRef(at.Role), at.RuleIndex, strings.Join(parts, "; ")))
		targets, verbs = nil, map[string][]string{}
	}
	for _, c := range cs {
		if c.GrantRef != at {
			flush()
			at = c.GrantRef
		}
		t := target(c.Permission)
		if _, ok := verbs[t]; !ok {
			targets = append(targets, t)
		}
		if !slices.Contains(verbs[t], c.Permission.Verb) {
			verbs[t] = append(verbs[t], c.Permission.Verb)
		}
	}
	flush()
	return lines
}

// show writes a name with a control character in it quoted, escapes and
// all, so that a comment shows it on one line.
func show(s string) string {
	if strings.ContainsFunc(s, unsafeRune) {
		return fmt.Sprintf("%+q", s)
	}
	return s
}

func showRef(o rbac.ObjectRef) string {
	return show(o.String())
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// objects writes the plan's roles and bindings, each role before its
// binding, every rule after a comment with its verdict and reason.
func (b *yamlWriter) objects(p rbac.Plan) {
	s := p.Objects()
	var ci, ri int
	for _, r := range p.Roles {
		if r.Namespace == "" {
			cr, crb := s.ClusterRoles[ci], s.ClusterRoleBindings[ci]
			b.role(cr.Kind, cr.Name, "", cr.Labels, r.Rules)
			b.binding(crb.Kind, crb.Name, "", crb.Labels, crb.Subjects, crb.RoleRef)
			ci++
			continue
		}
		role, rb := s.Roles[ri], s.RoleBindings[ri]
		b.role(role.Kind, role.Name, role.Namespace, role.Labels, r.Rules)
		b.binding(rb.Kind, rb.Name, rb.Namespace, rb.Labels, rb.Subjects, rb.RoleRef)
		ri++
	}
}

func (b *yamlWriter) head(kind, name, namespace string, labels map[string]string) {
	b.WriteString("---\napiVersion: " + yq(rbacv1.SchemeGroupVersion.String()) + "\nkind: " + yq(kind) + "\nmetadata:\n  name: " + yq(name) + "\n")
	if namespace != "" {
		b.WriteString("  namespace: " + yq(namespace) + "\n")
	}
	if len(labels) > 0 {
		b.WriteString("  labels:\n")
		for _, k := range slices.Sorted(maps.Keys(labels)) {
			b.WriteString("    " + yq(k) + ": " + yq(labels[k]) + "\n")
		}
	}
}

func (b *yamlWriter) role(kind, name, namespace string, labels map[string]string, rules []rbac.PlannedRule) {
	b.head(kind, name, namespace, labels)
	if len(rules) == 0 {
		b.WriteString("rules: []\n")
		return
	}
	b.WriteString("rules:\n")
	for _, pr := range rules {
		why := pr.Verdict.String()
		if pr.Reason != "" {
			why += ": " + pr.Reason
		}
		b.comment(why)
		r := pr.Rule
		first := true
		for _, f := range []struct {
			key    string
			values []string
		}{{"apiGroups", r.APIGroups}, {"resources", r.Resources}, {"resourceNames", r.ResourceNames},
			{"nonResourceURLs", r.NonResourceURLs}, {"verbs", r.Verbs}} {
			if f.values == nil {
				continue
			}
			lead := "  "
			if first {
				lead, first = "- ", false
			}
			b.WriteString(lead + f.key + ": " + yqList(f.values) + "\n")
		}
	}
}

func (b *yamlWriter) binding(kind, name, namespace string, labels map[string]string, subjects []rbacv1.Subject, role rbacv1.RoleRef) {
	b.head(kind, name, namespace, labels)
	b.WriteString("subjects:\n")
	for _, s := range subjects {
		b.WriteString("- kind: " + yq(s.Kind) + "\n")
		if s.APIGroup != "" {
			b.WriteString("  apiGroup: " + yq(s.APIGroup) + "\n")
		}
		b.WriteString("  name: " + yq(s.Name) + "\n")
		if s.Namespace != "" {
			b.WriteString("  namespace: " + yq(s.Namespace) + "\n")
		}
	}
	b.WriteString("roleRef:\n  apiGroup: " + yq(role.APIGroup) + "\n  kind: " + yq(role.Kind) + "\n  name: " + yq(role.Name) + "\n")
}

// yq double-quotes s for YAML, with every character but printable ASCII
// escaped: YAML reads U+0085, U+2028 and U+2029 as line breaks even inside
// quotes, which would fold them into spaces.
func yq(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			fmt.Fprintf(&b, `\U%08X`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func yqList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = yq(v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

package report

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Names RBAC takes that a shell or YAML would read as something else.
var hostile = []string{
	`x$(id);rm -rf ~'q"`, "--all", "a: b # c", "- [x]", "---", `back\slash`, "ünï€😀", "\ufeffbom", "*", "",
}

// Names that end a line in a shell or a YAML comment, and fold inside a
// quoted YAML value.
var breaking = []string{"a\nb", "a\rb", "a\u0085b", "a\u2028b", "a\u2029b", "a\x00b", "a\tb", "a\x7fb"}

func userBinding(name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
}

// plan is a plan for a User named name, with every name it holds hostile.
func plan(name string) rbac.Plan {
	id := rbac.Subject{Kind: rbac.KindUser, Name: name}
	rule := func(v rbac.Verdict, why string, r rbacv1.PolicyRule) rbac.PlannedRule {
		return rbac.PlannedRule{Rule: r, Verdict: v, Reason: why}
	}
	binding := rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "ns " + name, Name: name}
	return rbac.Plan{
		Subject: id,
		Name:    rbac.PlanName(id),
		Roles: []rbac.PlannedRole{
			{Rules: []rbac.PlannedRule{
				rule(rbac.Unobservable, "a reason with "+name, rbacv1.PolicyRule{NonResourceURLs: append([]string{"/x"}, hostile...), Verbs: []string{"get"}}),
			}},
			{Namespace: name, Rules: []rbac.PlannedRule{
				rule(rbac.Used, "", rbacv1.PolicyRule{APIGroups: hostile, Resources: append(hostile, breaking...), ResourceNames: append(breaking, hostile...), Verbs: []string{"get", name}}),
				rule(rbac.Excepted, "kept by exception "+name, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"*"}}),
			}},
		},
		Leave: []rbac.Leave{{Binding: binding, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: name},
			Entries: []rbac.Entry{{Index: 1, Subject: userBinding(name)}}, Delete: true}},
		Keep: []rbac.Kept{{Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: name}, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: name},
			Subject: rbac.Subject{Kind: rbac.KindGroup, Name: name}, Why: "why " + name}},
		Dropped:  []rbac.Change{{GrantRef: rbac.GrantRef{Binding: binding}, Permission: rbac.Permission{Verb: name, Resource: name}}},
		Narrowed: []rbac.Change{{GrantRef: rbac.GrantRef{Binding: binding}, Permission: rbac.Permission{Verb: "get", NonResourceURL: name}}},
		Notes:    []string{"note " + name},
	}
}

// The YAML is the plans' objects for any name, as the parser kubectl uses
// reads it back, and no name ends a comment line or starts a document.
func TestPlanYAMLHoldsAnyNameAsItIs(t *testing.T) {
	var plans []rbac.Plan
	for _, name := range append(slices.Clone(hostile[:len(hostile)-1]), breaking...) {
		plans = append(plans, plan(name))
	}
	plans = append(plans, rbac.Plan{Subject: rbac.Subject{Kind: rbac.KindUser, Name: "skipped\nx"}, Skipped: "why\u2028" + strings.Join(breaking, "")})
	var out bytes.Buffer
	if err := WritePlansYAML(&out, BuildPlans(rbac.Window{Cluster: "c\nd"}, 0, plans, "plan file\n.yaml")); err != nil {
		t.Fatal(err)
	}
	if i := strings.IndexFunc(out.String(), func(r rune) bool { return r != '\n' && unsafeRune(r) }); i >= 0 {
		t.Fatalf("a raw line-ending character at %d: %q", i, out.String()[max(0, i-40):i+5])
	}
	got, err := kube.ParseSnapshot(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var want rbac.Snapshot
	for _, p := range plans {
		o := p.Objects()
		want.ClusterRoles = append(want.ClusterRoles, o.ClusterRoles...)
		want.ClusterRoleBindings = append(want.ClusterRoleBindings, o.ClusterRoleBindings...)
		want.Roles = append(want.Roles, o.Roles...)
		want.RoleBindings = append(want.RoleBindings, o.RoleBindings...)
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Errorf("read back\n%s\nwant\n%s", g, w)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "---") && line != "---" {
			t.Errorf("a document starts at %q", line)
		}
	}
}

// Every step command, run by a shell, hands kubectl each name as one
// argument, and its patches take the identity's entries out at their
// indexes, refuse a binding changed since, and put them back. A name that
// would end the command line gets no command.
func TestStepCommandsKeepEveryNameOneArgument(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	for _, name := range hostile[:len(hostile)-1] {
		p := plan(name)
		p.Leave[0].Entries, p.Leave[0].Delete = []rbac.Entry{{Index: 0, Subject: userBinding(name)}, {Index: 2, Subject: userBinding(name)}}, false
		p.Leave = append(p.Leave, rbac.Leave{Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: name},
			Entries: []rbac.Entry{{Index: 0, Subject: userBinding(name)}}, Delete: true})
		subjects := []rbacv1.Subject{userBinding(name), userBinding("other"), userBinding(name), {Kind: rbacv1.GroupKind, Name: name}}
		steps := steps(p, "my plan.yaml")
		if len(steps) != 6 {
			t.Fatalf("%q: %d steps, want 6", name, len(steps))
		}
		b := p.Leave[0].Binding
		want := [][][]string{
			{{"apply", "-f", "my plan.yaml", "-l", rbac.PlanLabel + "=" + p.Name}},
			{{"get", "clusterrolebindings,rolebindings", "-A", "-l", rbac.PlanLabel + "=" + p.Name, "-o", "wide"}},
			{{"patch", "clusterrolebinding/" + name, "--type=json", "-p", ""}, {"patch", "rolebinding/" + name, "-n", b.Namespace, "--type=json", "-p", ""}},
			{{"auth", "can-i", "--list", "--as=" + name, "-n", b.Namespace}, {"auth", "can-i", "--list", "--as=" + name, "-n", name}},
			{{"patch", "clusterrolebinding/" + name, "--type=json", "-p", ""}, {"patch", "rolebinding/" + name, "-n", b.Namespace, "--type=json", "-p", ""}},
			{{"delete", "clusterrolebinding/" + name}},
		}
		if name == "" {
			want[3] = want[3][:1]
		}
		var take, back []byte
		for i, s := range steps {
			var got [][]string
			for _, c := range s.Commands {
				args := run(t, c)
				if args[0] == "patch" {
					last := len(args) - 1
					switch {
					case args[1] != "rolebinding/"+name:
					case i == 2:
						take = []byte(args[last])
					default:
						back = []byte(args[last])
					}
					args[last] = ""
				}
				got = append(got, args)
			}
			slices.SortFunc(got, func(a, b []string) int { return strings.Compare(strings.Join(a, "\x00"), strings.Join(b, "\x00")) })
			slices.SortFunc(want[i], func(a, b []string) int { return strings.Compare(strings.Join(a, "\x00"), strings.Join(b, "\x00")) })
			if !reflect.DeepEqual(got, want[i]) {
				t.Errorf("%q step %d: %q\nwant %q", name, i+1, got, want[i])
			}
		}
		left, err := jsonPatch(subjects, take)
		if err != nil || !reflect.DeepEqual(left, []rbacv1.Subject{subjects[1], subjects[3]}) {
			t.Errorf("%q: taking out left %v, %v", name, left, err)
		}
		if again, err := jsonPatch(left, back); err != nil || !reflect.DeepEqual(again, subjects) {
			t.Errorf("%q: putting back gave %v, %v", name, again, err)
		}
		changed := slices.Clone(subjects)
		changed[0], changed[1] = changed[1], changed[0]
		if _, err := jsonPatch(changed, take); err == nil {
			t.Errorf("%q: the patch edited a binding changed since", name)
		}
	}
	for _, name := range breaking {
		for _, s := range steps(plan(name), "plan.yaml") {
			if len(s.Commands) > 0 && strings.ContainsFunc(strings.Join(s.Commands, ""), unsafeRune) {
				t.Errorf("%q: a command holds it: %q", name, s.Commands)
			}
			if strings.Contains(s.Do, "Take it out") && len(s.Commands) > 0 {
				t.Errorf("%q: commands for a binding it names: %q", name, s.Commands)
			}
		}
	}
}

// run runs a command line in sh, with kubectl a function that prints its
// arguments, and returns them.
func run(t *testing.T, line string) []string {
	t.Helper()
	if !strings.HasPrefix(line, "kubectl ") {
		t.Fatalf("not a kubectl command: %q", line)
	}
	out, err := exec.Command("sh", "-c", `kubectl() { for a in "$@"; do printf '%s\0' "$a"; done; }; `+line).Output()
	if err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

// jsonPatch applies patch to a binding of subjects with the library the API
// server uses. A binding of no one is served without the field.
func jsonPatch(subjects []rbacv1.Subject, patch []byte) ([]rbacv1.Subject, error) {
	p, err := jsonpatch.DecodePatch(patch)
	if err != nil {
		return nil, err
	}
	doc, err := json.Marshal(rbacv1.RoleBinding{Subjects: subjects})
	if err != nil {
		return nil, err
	}
	if doc, err = p.Apply(doc); err != nil {
		return nil, err
	}
	var b rbacv1.RoleBinding
	err = json.Unmarshal(doc, &b)
	return b.Subjects, err
}

// A binding the plan deletes at the end binds no one once the identity is out
// of it, and is served without subjects. Putting it back then works, and is
// refused when someone else was bound meanwhile.
func TestPutsBackTheOnlySubjects(t *testing.T) {
	bot := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "demo", Name: "bot"}
	for _, subjects := range [][]rbacv1.Subject{{bot}, {bot, userBinding("system:serviceaccount:demo:bot")}} {
		l := rbac.Leave{Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "bots"}, Delete: true}
		for i, s := range subjects {
			l.Entries = append(l.Entries, rbac.Entry{Index: i, Subject: s})
		}
		take, back := patches(l)
		left, err := jsonPatch(subjects, []byte(take))
		if err != nil || len(left) != 0 {
			t.Fatalf("taking out %v left %v, %v", subjects, left, err)
		}
		if again, err := jsonPatch(left, []byte(back)); err != nil || !reflect.DeepEqual(again, subjects) {
			t.Errorf("putting back %v gave %v, %v", subjects, again, err)
		}
		if now, err := jsonPatch([]rbacv1.Subject{userBinding("other")}, []byte(back)); err == nil {
			t.Errorf("putting back %v replaced a subject bound since: %v", subjects, now)
		}
	}
}

// The steps follow what the plan holds: no apply when it creates nothing, no
// patch when it leaves nothing, a cluster-wide check when every binding it
// touches is cluster-wide, and none at all when it was skipped.
func TestStepsFollowWhatThePlanHolds(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	id := rbac.Subject{Kind: rbac.KindUser, Name: "alice"}
	crb := rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "admins"}
	leave := []rbac.Leave{{Binding: crb, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: "admin"},
		Entries: []rbac.Entry{{Index: 0, Subject: userBinding("alice")}}, Delete: true}}
	roles := []rbac.PlannedRole{{Rules: []rbac.PlannedRule{{Rule: rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}}, Verdict: rbac.Used}}}}
	for _, c := range []struct {
		name string
		plan rbac.Plan
		want [][]string // the first two arguments of each step's commands
	}{
		{"creates only", rbac.Plan{Subject: id, Name: "p", Roles: roles}, [][]string{{"apply -f"}, {"get clusterrolebindings,rolebindings"}}},
		{"leaves only, cluster-wide", rbac.Plan{Subject: id, Name: "p", Leave: leave},
			[][]string{{"patch clusterrolebinding/admins"}, {"auth can-i"}, {"patch clusterrolebinding/admins"}, {"delete clusterrolebinding/admins"}}},
		{"skipped", rbac.Plan{Subject: id, Name: "p", Roles: roles, Leave: leave, Skipped: "only a User or a ServiceAccount makes requests of its own"}, nil},
	} {
		var got [][]string
		for _, s := range steps(c.plan, "plan.yaml") {
			var cmds []string
			for _, line := range s.Commands {
				args := run(t, line)
				cmds = append(cmds, strings.Join(args[:2], " "))
				if args[0] == "auth" && slices.Contains(args, "-n") {
					t.Errorf("%s: a cluster-wide plan checks one namespace: %q", c.name, args)
				}
			}
			got = append(got, cmds)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: steps %q, want %q", c.name, got, c.want)
		}
	}
}

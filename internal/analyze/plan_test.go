package analyze

import (
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

var alice = rbac.Subject{Kind: rbac.KindUser, Name: "alice"}

func userSubject(name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
}

func planFor(t *testing.T, s rbac.Snapshot, usage []rbac.Usage, id rbac.Subject) rbac.Plan {
	t.Helper()
	plans := Generate(s, usage, window(), Options{}, []rbac.Subject{id})
	if len(plans) != 1 {
		t.Fatalf("%d plans for one subject", len(plans))
	}
	return plans[0]
}

func roleIn(p rbac.Plan, ns string) *rbac.PlannedRole {
	for i := range p.Roles {
		if p.Roles[i].Namespace == ns {
			return &p.Roles[i]
		}
	}
	return nil
}

// roleAllows reports whether a planned role allows the request.
func roleAllows(r *rbac.PlannedRole, req rbac.Request) bool {
	return r != nil && slices.ContainsFunc(r.Rules, func(pr rbac.PlannedRule) bool { return rbac.RuleAllows(req, &pr.Rule) })
}

func get(group, resource, sub string) rbac.Request {
	return rbac.Request{Verb: "get", APIGroup: group, Resource: resource, Subresource: sub, ResourceRequest: true}
}

// An idle cluster-admin that read pods once keeps that read in its
// namespace, and of the wildcard only what the log cannot show: bind and
// escalate on roles, the kubelet's resources. Never `*` as a verb on
// resources.
func TestPlanKeepsTheBlindSpotsOfAWildcardNotTheWildcard(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("admin-ish", rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("ops", "admin-ish", userSubject("alice"))},
	}
	p := planFor(t, s, []rbac.Usage{use(alice, "get", "", "pods", "web")}, alice)
	if p.Skipped != "" {
		t.Fatal(p.Skipped)
	}
	cluster, web := roleIn(p, ""), roleIn(p, "web")
	if !roleAllows(web, get("", "pods", "")) || roleAllows(web, rbac.Request{Verb: "delete", Resource: "pods", ResourceRequest: true}) {
		t.Errorf("the Role in web does not hold exactly the read of pods: %+v", web)
	}
	bind := rbac.Request{Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles", ResourceRequest: true}
	if !roleAllows(cluster, bind) || !roleAllows(cluster, get("", "nodes", "proxy")) {
		t.Errorf("the ClusterRole lacks bind on clusterroles or get on nodes/proxy: %+v", cluster)
	}
	for _, req := range []rbac.Request{get("", "secrets", ""), get("apps", "deployments", ""), {Verb: "delete", Resource: "nodes", ResourceRequest: true}} {
		if roleAllows(cluster, req) || roleAllows(web, req) {
			t.Errorf("a created role allows %+v, which the log would have shown", req)
		}
	}
	for _, r := range p.Roles {
		for _, pr := range r.Rules {
			if slices.Contains(pr.Rule.Verbs, "*") {
				t.Errorf("rule %+v keeps * as a verb", pr.Rule)
			}
			if pr.Verdict == rbac.Unobservable && pr.Reason == "" {
				t.Errorf("rule %+v is kept for what the log cannot show, without saying what", pr.Rule)
			}
		}
	}
	if len(p.Leave) != 1 || p.Leave[0].Binding.Name != "ops" || !p.Leave[0].Delete {
		t.Errorf("leave %+v, want ClusterRoleBinding ops deleted", p.Leave)
	}
	if len(p.Narrowed) != 1 || p.Narrowed[0].Permission.Verb != "*" {
		t.Errorf("narrowed %+v, want the wildcard", p.Narrowed)
	}
}

// A ClusterRoleBinding used in two namespaces becomes a Role in each, and a
// cluster-wide list stays in the ClusterRole, which a Role does not repeat.
func TestPlanScopesUseToTheNamespacesItWasIn(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("read", "reader", saSubject("ci", "bot"))},
	}
	bot := sa("ci", "bot")
	p := planFor(t, s, []rbac.Usage{use(bot, "get", "", "pods", "a"), use(bot, "get", "", "pods", "b"), use(bot, "list", "", "pods", ""),
		use(bot, "list", "", "pods", "a")}, bot)
	if p.Name != "kbg-sa-ci.bot" {
		t.Errorf("name %q", p.Name)
	}
	var namespaces []string
	for _, r := range p.Roles {
		namespaces = append(namespaces, r.Namespace)
	}
	if !slices.Equal(namespaces, []string{"", "a", "b"}) {
		t.Fatalf("roles in %q, want the ClusterRole then a and b", namespaces)
	}
	list := rbac.Request{Verb: "list", Resource: "pods", ResourceRequest: true}
	if !roleAllows(roleIn(p, ""), list) || roleAllows(roleIn(p, ""), get("", "pods", "")) || !roleAllows(roleIn(p, "a"), get("", "pods", "")) ||
		roleAllows(roleIn(p, "a"), list) {
		t.Errorf("roles %+v", p.Roles)
	}
	if len(p.Narrowed) != 1 || p.Narrowed[0].Permission.Verb != "get" {
		t.Errorf("narrowed %+v, want get pods, now in two namespaces only", p.Narrowed)
	}
}

// A shared binding loses only the identity's entry; others stay, and a
// binding Kubernetes manages is kept, with why, while the identity's own
// binding to a managed role is replaced and the role left alone.
func TestPlanLeavesSharedBindingsAndKeepsManagedOnes(t *testing.T) {
	managed := metav1.ObjectMeta{Name: "system:basic", Annotations: map[string]string{autoupdateAnnotation: "true"}, ManagedFields: rbactest.Old("subjects")}
	view := clusterRole("view", podsRead)
	view.Labels = map[string]string{bootstrapLabel: "rbac-defaults"}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{view, clusterRole("cm", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}})},
		RoleBindings: []rbacv1.RoleBinding{
			roleBinding("app", "team", "cm", userSubject("bob"), userSubject("alice")),
			roleBinding("app", "alice-view", "view", userSubject("alice")),
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: managed, Subjects: []rbacv1.Subject{userSubject("alice")},
			RoleRef: rbacv1.RoleRef{Kind: rbac.KindClusterRole, Name: "view"}}},
	}
	p := planFor(t, s, []rbac.Usage{use(alice, "get", "", "configmaps", "app"), use(alice, "list", "", "pods", "app")}, alice)
	var left []string
	for _, l := range p.Leave {
		left = append(left, l.Binding.Name)
		if l.Binding.Name == "team" && (l.Delete || len(l.Entries) != 1 || l.Entries[0].Index != 1) {
			t.Errorf("team: %+v, want alice's entry at 1 out and bob kept", l)
		}
	}
	if !slices.Equal(left, []string{"alice-view", "team"}) {
		t.Errorf("leaves %q", left)
	}
	if len(p.Keep) != 1 || p.Keep[0].Binding.Name != "system:basic" || !strings.Contains(p.Keep[0].Why, "manages") {
		t.Errorf("keep %+v, want the managed binding with why", p.Keep)
	}
	// The managed binding grants list pods cluster-wide and stays, so the new
	// roles need not copy it.
	if roleAllows(roleIn(p, "app"), rbac.Request{Verb: "list", Resource: "pods", ResourceRequest: true}) {
		t.Errorf("the Role copies what the managed binding keeps granting: %+v", p.Roles)
	}
}

// A grant through a group stays; a request it allowed every time is not
// copied, one it allowed only sometimes is.
func TestPlanKeepsGroupGrantsAndCopiesOnlyWhatTheyMissed(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("reader", podsRead), clusterRole("own", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{
			roleBinding("app", "devs", "reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
			roleBinding("app", "alice", "own", userSubject("alice")),
		},
	}
	always := use(alice, "get", "", "pods", "app", "devs")
	always.CommonGroups = []string{"devs"}
	sometimes := use(alice, "list", "", "pods", "app", "devs")
	p := planFor(t, s, []rbac.Usage{always, sometimes}, alice)
	app := roleIn(p, "app")
	if roleAllows(app, get("", "pods", "")) || !roleAllows(app, rbac.Request{Verb: "list", Resource: "pods", ResourceRequest: true}) {
		t.Errorf("Role in app %+v, want list pods only", app)
	}
	if len(p.Keep) != 1 || p.Keep[0].Subject.Kind != rbac.KindGroup {
		t.Errorf("keep %+v, want the devs binding", p.Keep)
	}
}

// Hidden control-plane identities and a name another object holds get no
// plan, with why.
func TestPlanSkipsHiddenIdentitiesAndTakenNames(t *testing.T) {
	coredns := sa("kube-system", "coredns")
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("dns", "reader", saSubject("kube-system", "coredns")),
			crb("alice", "reader", userSubject("alice")),
			crb(rbac.PlanName(alice), "reader", userSubject("bob")),
		},
	}
	if p := planFor(t, s, nil, coredns); p.Skipped != hiddenIdentity {
		t.Errorf("coredns: %q", p.Skipped)
	}
	if p := planFor(t, s, nil, alice); !strings.Contains(p.Skipped, "ClusterRoleBinding kbg-user-alice") || len(p.Leave) != 0 {
		t.Errorf("alice: %+v", p)
	}
	if p := planFor(t, s, nil, rbac.Subject{Kind: rbac.KindUser, Name: "nobody"}); p.Skipped == "" {
		t.Error("a plan for an identity nothing names")
	}
}

// A plan is refused when applying it would rewrite a role others are bound
// to, and for a group, which makes no request of its own.
func TestPlanRefusesToChangeOthersAccess(t *testing.T) {
	name := rbac.PlanName(alice)
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("reader", podsRead), clusterRole(name, podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("alice", "reader", userSubject("alice")),
			crb("ops", "reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "ops"}),
		},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("app", "shared", name, userSubject("bob"))},
	}
	if p := planFor(t, s, nil, alice); !strings.Contains(p.Skipped, "RoleBinding app/shared binds others to ClusterRole "+name) || len(p.Roles)+len(p.Leave) != 0 {
		t.Errorf("alice: skipped %q, roles %+v, leave %+v", p.Skipped, p.Roles, p.Leave)
	}
	if p := planFor(t, s, nil, rbac.Subject{Kind: rbac.KindGroup, Name: "ops"}); p.Skipped != "only a User or a ServiceAccount makes requests of its own" {
		t.Errorf("group: skipped %q", p.Skipped)
	}
}

// A recorded request no grant allows now is not copied into the new roles,
// and the plan says how many kinds it leaves out.
func TestPlanNotesRequestsNoGrantAllowsNow(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("alice", "reader", userSubject("alice"))},
	}
	pods := use(alice, "get", "", "pods", "app")
	for _, c := range []struct {
		usage []rbac.Usage
		note  string
	}{
		{[]rbac.Usage{pods}, ""},
		{[]rbac.Usage{pods, use(alice, "delete", "", "secrets", "app")}, "1 recorded kind of request matches no grant it holds now"},
		{[]rbac.Usage{pods, use(alice, "delete", "", "secrets", "app"), use(alice, "create", "", "configmaps", "app")},
			"2 recorded kinds of request match no grant it holds now"},
	} {
		p := planFor(t, s, c.usage, alice)
		notes := strings.Join(p.Notes, "\n")
		if c.note == "" && strings.Contains(notes, "matches no grant") || !strings.Contains(notes, c.note) {
			t.Errorf("%d requests: notes %q, want %q", len(c.usage), p.Notes, c.note)
		}
		for _, req := range []rbac.Request{{Verb: "delete", Resource: "secrets", ResourceRequest: true},
			{Verb: "create", Resource: "configmaps", ResourceRequest: true}} {
			if roleAllows(roleIn(p, "app"), req) || roleAllows(roleIn(p, ""), req) {
				t.Errorf("%d requests: the new roles allow %s %s, which alice does not hold", len(c.usage), req.Verb, req.Resource)
			}
		}
		if !roleAllows(roleIn(p, "app"), rbac.Request{Verb: "get", Resource: "pods", ResourceRequest: true}) {
			t.Errorf("%d requests: the new role in app drops get pods", len(c.usage))
		}
	}
}

// Requests a ClusterRoleBinding allowed in some namespaces go in Roles there,
// so the plan says that the next namespace is refused.
func TestPlanNotesNamespacesItHasNotSeen(t *testing.T) {
	op := saSubject("ops", "tenants")
	secrets := rbacv1.PolicyRule{Verbs: []string{"get", "list", "create"}, APIGroups: []string{""}, Resources: []string{"secrets"}}
	cluster := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("operator", secrets)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("operator", "operator", op)},
	}
	local := rbac.Snapshot{ClusterRoles: cluster.ClusterRoles, RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "operator", "operator", op)}}
	id := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "ops", Name: "tenants"}
	const note = "in any other, such as one created later, it is refused"
	for name, c := range map[string]struct {
		s     rbac.Snapshot
		usage []rbac.Usage
		want  string
	}{
		"two namespaces": {cluster, []rbac.Usage{use(id, "create", "", "secrets", "a"), use(id, "create", "", "secrets", "b"), use(id, "get", "", "secrets", "b")},
			"what ClusterRoleBinding operator allows in every namespace, the new Roles allow only in the 2 where it was used, a and b: "},
		"one namespace": {cluster, []rbac.Usage{use(id, "create", "", "secrets", "a")},
			"what ClusterRoleBinding operator allows in every namespace, the new Roles allow only in the 1 where it was used, a: "},
		"many namespaces": {cluster, []rbac.Usage{use(id, "get", "", "secrets", "a"), use(id, "get", "", "secrets", "b"), use(id, "get", "", "secrets", "c"), use(id, "get", "", "secrets", "d")},
			"only in the 4 where it was used, a, b, c and 1 more: "},
		"a request across the cluster":            {cluster, []rbac.Usage{use(id, "list", "", "secrets", "")}, ""},
		"the same request across the cluster too": {cluster, []rbac.Usage{use(id, "list", "", "secrets", "a"), use(id, "list", "", "secrets", "")}, ""},
		"a RoleBinding":                           {local, []rbac.Usage{use(id, "get", "", "secrets", "a")}, ""},
	} {
		p := planFor(t, c.s, c.usage, id)
		notes := strings.Join(p.Notes, "\n")
		if c.want == "" && strings.Contains(notes, note) || c.want != "" && (!strings.Contains(notes, c.want) || !strings.Contains(notes, note)) {
			t.Errorf("%s: notes %q, want %q", name, p.Notes, c.want)
		}
	}
}

// The collector counts a create with each get of pods/exec, as an API server
// since Kubernetes 1.35 checks both. An older one checks the get alone, so a
// subject may hold no create, and the plan has nothing to say about it.
func TestPlanDoesNotNoteAnImpliedCreate(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("exec", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods/exec"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("alice", "exec", userSubject("alice"))},
	}
	exec := func(verb string, count int64) rbac.Usage {
		u := use(alice, verb, "", "pods", "app")
		u.Subresource, u.Count = "exec", count
		return u
	}
	for _, c := range []struct {
		creates int64
		noted   bool
	}{{3, false}, {4, true}} {
		p := planFor(t, s, []rbac.Usage{exec("get", 3), exec("create", c.creates)}, alice)
		if noted := strings.Contains(strings.Join(p.Notes, "\n"), "matches no grant"); noted != c.noted {
			t.Errorf("3 gets and %d creates of pods/exec: notes %q, want one: %v", c.creates, p.Notes, c.noted)
		}
	}
}

// Applying a plan and generating again, while the new objects are younger
// than the window, changes nothing: the plan's own objects are replaced in
// place with their rules, not left or kept aside.
func TestGeneratingAgainAfterApplyingChangesNothing(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("editor", rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{""}, Resources: []string{"configmaps", "secrets"}})},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("app", "edit", "editor", userSubject("alice"))},
	}
	usage := []rbac.Usage{use(alice, "get", "", "configmaps", "app"), use(alice, "watch", "", "configmaps", "app")}
	first := planFor(t, s, usage, alice)
	applied, err := operate(s, first)
	if err != nil {
		t.Fatal(err)
	}
	young := metav1.NewTime(start.Add(20 * time.Hour))
	for i := range applied.Roles {
		applied.Roles[i].CreationTimestamp = young
	}
	for i := range applied.RoleBindings {
		applied.RoleBindings[i].CreationTimestamp = young
	}
	again := planFor(t, applied, usage, alice)
	if again.Name != first.Name || len(again.Leave) != 0 || len(again.Keep) != 0 || len(again.Dropped)+len(again.Narrowed) != 0 {
		t.Fatalf("second plan changes something: %s", showPlans([]rbac.Plan{again}))
	}
	if again.Roles[0].Namespace != "app" || len(again.Roles) != 1 {
		t.Fatalf("roles %+v", again.Roles)
	}
	for _, pr := range first.Roles[0].Rules {
		for _, v := range pr.Rule.Verbs {
			if !roleAllows(&again.Roles[0], rbac.Request{Verb: v, Resource: pr.Rule.Resources[0], ResourceRequest: true}) {
				t.Errorf("the second plan loses %s %s", v, pr.Rule.Resources[0])
			}
		}
	}
}

// A lock the identity gets and updates keeps its create in the generated
// Role, with why, since it is made again only when it is missing.
func TestGeneratedRoleKeepsImpliedCreate(t *testing.T) {
	const coord = "coordination.k8s.io"
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("locker", rule("create,delete,get,update", coord, "leases"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "lock", "locker", userSubject("alice"))},
	}
	p := planFor(t, s, []rbac.Usage{use(alice, "get", coord, "leases", "a"), use(alice, "update", coord, "leases", "a")}, alice)
	r := roleIn(p, "a")
	create := rbac.Request{Verb: "create", APIGroup: coord, Resource: "leases", ResourceRequest: true}
	if !roleAllows(r, create) || roleAllows(r, rbac.Request{Verb: "delete", APIGroup: coord, Resource: "leases", ResourceRequest: true}) {
		t.Fatalf("the Role in a does not keep create and drop delete: %+v", r)
	}
	for _, pr := range r.Rules {
		if rbac.RuleAllows(create, &pr.Rule) && (pr.Verdict != rbac.Unobservable || !strings.Contains(pr.Reason, "only when it is missing")) {
			t.Errorf("create is kept as %s (%q), want Unobservable for the upkeep", pr.Verdict, pr.Reason)
		}
	}
}

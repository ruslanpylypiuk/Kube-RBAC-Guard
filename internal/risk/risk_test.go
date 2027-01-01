package risk

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

var (
	clusterWide = rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "b"}
	kubeSystem  = rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "kube-system", Name: "b"}
	oneSpace    = rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "b"}
)

// want is the catalogue of docs/plan.md, phase 4: an entry ("named" when
// resourceNames keeps its level), the verbs, the API group, the resources,
// and the levels cluster-wide, in kube-system and in another namespace.
const want = `
full-control named        | *                        | *                            | *                                     | C C H
read-secrets              | get list watch           |                              | secrets                               | C C H
read-secrets              | patch                    |                              | secrets                               | H H M
mint-tokens               | create                   |                              | serviceaccounts/token                 | C C H
impersonate named         | impersonate              |                              | users groups                          | C - -
impersonate named         | impersonate              |                              | serviceaccounts                       | C C H
impersonate named         | impersonate              | authentication.k8s.io        | uids userextras/scopes                | M - -
impersonate named         | impersonate:user-info    | authentication.k8s.io        | users groups                          | H - -
impersonate named         | impersonate:serviceaccount | authentication.k8s.io      | serviceaccounts                       | H H M
impersonate named         | impersonate:arbitrary-node | authentication.k8s.io      | nodes                                 | H - -
escalate-roles named      | escalate                 | rbac.authorization.k8s.io    | clusterroles                          | C - -
escalate-roles named      | escalate                 | rbac.authorization.k8s.io    | roles                                 | C C H
bind-roles named          | bind                     | rbac.authorization.k8s.io    | clusterroles roles                    | C C H
kubelet-api               | get create update patch delete |                        | nodes/proxy                           | C - -
exec-pods                 | create get               |                              | pods/exec pods/attach                 | C C H
exec-pods                 | update patch             |                              | pods/ephemeralcontainers              | C C H
create-workloads          | create                   |                              | pods                                  | C C H
create-workloads          | create update patch      |                              | replicationcontrollers                | C C H
create-workloads          | create update patch      | apps                         | deployments daemonsets statefulsets replicasets | C C H
create-workloads          | create update patch      | batch                        | jobs cronjobs                         | C C H
patch-pods                | update patch             |                              | pods                                  | H H M
admission                 | create update patch      | admissionregistration.k8s.io | mutatingwebhookconfigurations mutatingadmissionpolicies mutatingadmissionpolicybindings | C - -
admission                 | create update patch      | admissionregistration.k8s.io | validatingwebhookconfigurations       | H - -
aggregated-apis           | create update patch      | apiregistration.k8s.io       | apiservices                           | H - -
sign-certificates named   | update patch             | certificates.k8s.io          | certificatesigningrequests/approval certificatesigningrequests/status | H - -
sign-certificates named   | approve sign             | certificates.k8s.io          | signers                               | H - -
persistent-volumes        | create                   |                              | persistentvolumes                     | H - -
steer-pods                | update patch             |                              | nodes                                 | M - -
pod-security-labels       | update patch             |                              | namespaces                            | M M M
reach-pods                | create get               |                              | pods/portforward                      | M M M
reach-pods                | get create update patch delete |                        | pods/proxy services/proxy             | M M M
cluster-config named      | update patch             |                              | configmaps                            | H H -
`

var levels = map[string]rbac.RiskLevel{"-": 0, "M": rbac.Medium, "H": rbac.High, "C": rbac.Critical}

func levelOf(id string, reached []Match) rbac.RiskLevel {
	for _, m := range reached {
		if m.ID == id {
			return m.Level
		}
	}
	return 0
}

// One Memo asked of every kind of permission and binding mixes up none of them.
func TestMemoAnswersAsReached(t *testing.T) {
	m := Memo{}
	elsewhere := rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "other", Name: "c"}
	for range 2 { // the second answers are kept ones
		for _, binding := range []rbac.ObjectRef{clusterWide, kubeSystem, oneSpace, elsewhere} {
			for _, named := range []bool{false, true} {
				for _, verb := range []string{"*", "get", "create", "patch", "impersonate"} {
					for _, group := range []string{"*", "", "apps", authnGroup} {
						for _, resource := range []string{"*", "secrets", "pods", "deployments", "userextras/scopes", "userextras/*"} {
							p := rbac.Permission{Verb: verb, APIGroup: group, Resource: resource}
							if got, want := m.Reached(p, binding, named), Reached(p, binding, named); !reflect.DeepEqual(got, want) {
								t.Errorf("%s %s.%s through %s, named %t: %v, want %v", verb, resource, group, binding, named, got, want)
							}
						}
					}
				}
				if got := m.Reached(rbac.Permission{Verb: "*", NonResourceURL: "*"}, binding, named); got != nil {
					t.Errorf("a non-resource URL reaches %v", got)
				}
			}
		}
	}
}

func TestCatalogue(t *testing.T) {
	listed := 0
	for _, line := range strings.Split(strings.TrimSpace(want), "\n") {
		f := strings.Split(line, "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		id, keepNamed := strings.CutSuffix(f[0], " named")
		group, at := f[2], strings.Fields(f[4])
		for _, verb := range strings.Fields(f[1]) {
			for _, resource := range strings.Fields(f[3]) {
				listed++
				for i, binding := range []rbac.ObjectRef{clusterWide, kubeSystem, oneSpace} {
					level := levels[at[i]]
					p := rbac.Permission{Verb: verb, APIGroup: group, Resource: resource}
					check := func(how string, p rbac.Permission, named bool, want rbac.RiskLevel) {
						t.Helper()
						if got := levelOf(id, Reached(p, binding, named)); got != want {
							t.Errorf("%s: %s %s.%s through %s, %s: level %v, want %v", id, p.Verb, p.Resource, p.APIGroup, binding, how, got, want)
						}
					}
					check("as listed", p, false, level)
					named := level
					if !keepNamed && named > 0 {
						named--
					}
					check("named", p, true, named)
					if id == fullControl || level == 0 {
						continue
					}
					// A wildcard may reach a more dangerous row of the same entry.
					wider := func(how string, p rbac.Permission) {
						t.Helper()
						if got := levelOf(id, Reached(p, binding, false)); got < level {
							t.Errorf("%s: %s %s.%s through %s, %s: level %v, want at least %v", id, p.Verb, p.Resource, p.APIGroup, binding, how, got, level)
						}
					}
					wider("any verb", rbac.Permission{Verb: "*", APIGroup: group, Resource: resource})
					wider("any group", rbac.Permission{Verb: verb, APIGroup: "*", Resource: resource})
					wider("any resource", rbac.Permission{Verb: verb, APIGroup: group, Resource: "*"})
					if _, sub, ok := strings.Cut(resource, "/"); ok {
						check("*/"+sub, rbac.Permission{Verb: verb, APIGroup: group, Resource: "*/" + sub}, false, level)
					}
				}
			}
		}
	}
	inCatalogue := 0
	for _, e := range catalogue {
		if e.why == "" || !strings.HasSuffix(e.why, ".") {
			t.Errorf("%s: why %q is not a sentence", e.id, e.why)
		}
		for _, r := range e.rows {
			inCatalogue += len(r.verbs) * len(r.resources)
		}
	}
	if listed != inCatalogue {
		t.Errorf("the catalogue holds %d permissions, this test %d", inCatalogue, listed)
	}
}

func TestNearMisses(t *testing.T) {
	for _, p := range []rbac.Permission{
		{Verb: "get", Resource: "pods/log"},
		{Verb: "get", Resource: "pods/*"}, // not a wildcard to RBAC
		{Verb: "impersonate", APIGroup: "authentication.k8s.io", Resource: "userextras/*"},
		{Verb: "impersonate", APIGroup: "authentication.k8s.io", Resource: "*/*"},
		{Verb: "get", Resource: "pods"},
		{Verb: "get", APIGroup: "example.com", Resource: "secrets"},
		{Verb: "create", Resource: "secrets"},
		{Verb: "create", Resource: "serviceaccounts"},
		{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"},
		{Verb: "impersonate-on:user-info:list", Resource: "secrets"},
		{Verb: "get", NonResourceURL: "*"},
		{Verb: "*", APIGroup: "argoproj.io", Resource: "*"},
	} {
		if got := Reached(p, clusterWide, false); len(got) != 0 {
			t.Errorf("%+v reaches %+v, want nothing", p, got)
		}
	}
}

// A permission that reaches everything is reported as that alone, with the
// requests of every other entry grouped by entry.
func TestFullControlStandsAlone(t *testing.T) {
	got := Reached(rbac.Permission{Verb: "*", APIGroup: "*", Resource: "*"}, clusterWide, false)
	if len(got) != 1 || got[0].Risk != (rbac.Risk{Level: rbac.Critical, ID: fullControl}) || len(got[0].Parts) != len(catalogue)-1 {
		t.Fatalf("reached %d entries, the first %v with %d parts; want full-control with %d", len(got), got[0].Risk, len(got[0].Parts), len(catalogue)-1)
	}
	for _, p := range []rbac.Permission{{Verb: "*", Resource: "*"}, {Verb: "get", APIGroup: "*", Resource: "*"}, {Verb: "*", APIGroup: "*", Resource: "secrets"}} {
		if levelOf(fullControl, Reached(p, clusterWide, false)) != 0 {
			t.Errorf("%+v is not full control", p)
		}
	}
}

func TestReachedSortsByLevelThenCatalogue(t *testing.T) {
	var ids []string
	for _, m := range Reached(rbac.Permission{Verb: "get", APIGroup: "", Resource: "*"}, clusterWide, false) {
		ids = append(ids, m.Level.String()+" "+m.ID)
	}
	if got, want := strings.Join(ids, ", "), "Critical read-secrets, Critical kubelet-api, Critical exec-pods, Medium reach-pods"; got != want {
		t.Errorf("get on every core resource reaches %s, want %s", got, want)
	}
}

func TestExercised(t *testing.T) {
	parts := Reached(rbac.Permission{Verb: "impersonate", APIGroup: "authentication.k8s.io", Resource: "*"}, clusterWide, false)[0].Parts
	if !Exercised(parts[0], "impersonate", "authentication.k8s.io", "userextras/scopes") {
		t.Error("impersonating an extra exercises impersonate, whatever its key")
	}
	for _, r := range []Request{{"impersonate", "", "users"}, {"impersonate", "authentication.k8s.io", "userextras"}, {"get", "authentication.k8s.io", "uids"}} {
		if Exercised(parts[0], r.Verb, r.APIGroup, r.Resource) {
			t.Errorf("%+v is not a request of %+v", r, parts[0])
		}
	}
}

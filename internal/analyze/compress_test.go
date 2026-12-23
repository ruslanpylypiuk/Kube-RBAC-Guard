package analyze

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// RBAC compares a rule's values byte for byte, so "get,list" is one verb,
// which no request has, and "pods,secrets" one resource. A suggested or
// generated rule keeps such a value whole: split, it would grant get and list,
// or secrets, which nobody granted or used.
func TestAValueWithACommaStaysOneValue(t *testing.T) {
	const everything = "" // no suggestion: the rule stays as it is
	show := func(r rbacv1.PolicyRule) string {
		return fmt.Sprintf("%q %q %q %q", r.Verbs, r.APIGroups, slices.Concat(r.Resources, r.NonResourceURLs), r.ResourceNames)
	}
	for name, tc := range map[string]struct {
		rule      rbacv1.PolicyRule
		usage     []rbac.Usage
		except    string // a resource that an exception keeps get on
		suggested string
		generated []string
	}{
		"verb": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"get,list", "delete"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
			suggested: `["get,list"] [""] ["secrets"] []`,
			generated: []string{`["get,list"] [""] ["secrets"] []`},
		},
		"verb next to a real one": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"get,list", "get", "delete"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
			usage:     []rbac.Usage{use(alice, "get", "", "secrets", "")},
			suggested: `["get" "get,list"] [""] ["secrets"] []`,
			generated: []string{`["get"] [""] ["secrets"] []`, `["get,list"] [""] ["secrets"] []`},
		},
		"verb on a URL": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"get,post"}, NonResourceURLs: []string{"/metrics", "/a,/b"}},
			suggested: everything,
			generated: []string{`["get,post"] [] ["/a,/b" "/metrics"] []`},
		},
		"resource": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"get", "delete"}, APIGroups: []string{""}, Resources: []string{"pods,secrets"}},
			except:    "pods,secrets",
			suggested: `["get"] [""] ["pods,secrets"] []`,
			generated: []string{`["get"] [""] ["pods,secrets"] []`},
		},
		// Who holds a wildcard can ask for such a resource. The answer is 404,
		// but the authorizer allowed it, so it counts as a use.
		"resource requested through a wildcard": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"list"}, APIGroups: []string{"apps"}, Resources: []string{"*"}},
			usage:     []rbac.Usage{use(alice, "list", "apps", "deployments,statefulsets", "")},
			suggested: `["list"] ["apps"] ["deployments,statefulsets"] []`,
			generated: []string{`["list"] ["apps"] ["deployments,statefulsets"] []`},
		},
		"API group and object name": {
			rule:      rbacv1.PolicyRule{Verbs: []string{"get,list", "delete"}, APIGroups: []string{"apps,batch"}, Resources: []string{"jobs"}, ResourceNames: []string{"b,a"}},
			suggested: `["get,list"] ["apps,batch"] ["jobs"] ["b,a"]`,
			generated: []string{`["get,list"] ["apps,batch"] ["jobs"] ["b,a"]`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", tc.rule)},
				ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", userSubject("alice"))}}
			w := window()
			w.NamedResources = []rbac.NamedResource{{APIGroup: "apps,batch", Resource: "jobs"}}
			var opts Options
			if tc.except != "" {
				scope, err := rbac.PermissionScope(0, "get", "", tc.except, "")
				if err != nil {
					t.Fatal(err)
				}
				opts.Exceptions = []rbac.Exception{exceptionFor("e", Analyze(s, tc.usage, w, opts).Findings[0], scope)}
			}

			var suggested []string
			if sg := Analyze(s, tc.usage, w, opts).Findings[0].Suggestion; sg != nil {
				for _, r := range sg.Rules {
					suggested = append(suggested, show(r))
				}
			}
			if got := strings.Join(suggested, " + "); got != tc.suggested {
				t.Errorf("suggested %s, want %s", got, tc.suggested)
			}

			var generated []string
			for _, role := range Generate(s, tc.usage, w, opts, []rbac.Subject{alice})[0].Roles {
				for _, r := range role.Rules {
					generated = append(generated, show(r.Rule))
					if r.Verdict == rbac.Unobservable && r.Reason == "" {
						t.Errorf("generated %s without saying what the log cannot show", show(r.Rule))
					}
				}
			}
			if !slices.Equal(generated, tc.generated) {
				t.Errorf("generated %s, want %s", generated, tc.generated)
			}
		})
	}
}

// Whatever bytes the values hold, the rules that compress writes allow a
// request exactly when one of the shapes does. The shapes take their values
// from two strings and what a separator makes of them.
func FuzzCompress(f *testing.F) {
	one, two := []byte{2, 0, 0, 0}, []byte{0, 0, 0, 0, 1, 0, 0, 0}
	for _, sep := range []string{",", ", ", ";", "/", "|", "\x00", ":", "3:"} {
		f.Add(one, "get", "list", sep, false)
		f.Add(two, "get", "list", sep, true)
		f.Add(slices.Concat(one, two), "get", "list", sep, false)
		f.Add([]byte{0, 0, 2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0}, "pods", "secrets", sep, true) // resources
		f.Add([]byte{0, 0, 2, 1, 0, 1, 0, 1, 2, 0, 1, 1}, "/a", "/b", sep, false)                   // URLs
	}
	f.Add([]byte{0, 1, 2, 0, 3, 0, 1, 0, 4, 5, 0, 0}, "*", "", ",", false)
	f.Fuzz(func(t *testing.T, picks []byte, a, b, sep string, named bool) {
		values := []string{a, b, a + sep + b, b + sep + a, a + sep, sep + b}
		value := func(i byte) string { return values[int(i)%len(values)] }
		var names []string
		if named {
			names = values[:3]
		}
		keep := map[concrete]bool{}
		var shapes []rbacv1.PolicyRule
		for ; len(picks) >= 4 && len(keep) < 16; picks = picks[4:] {
			c := concrete{verb: value(picks[0]), apiGroup: value(picks[1]), resource: value(picks[2])}
			if picks[3]%2 == 1 {
				c = concrete{verb: c.verb, url: "/" + c.resource}
			}
			keep[c] = true
			shapes = append(shapes, c.rule(names))
		}

		rules := compress(keep, names)
		if again := compress(keep, names); !reflect.DeepEqual(rules, again) {
			t.Fatalf("two results for one input: %q and %q", rules, again)
		}
		asked := rbacv1.PolicyRule{Verbs: values, APIGroups: values, Resources: values, ResourceNames: append(names, "other")}
		for _, v := range values {
			asked.NonResourceURLs = append(asked.NonResourceURLs, "/"+v)
		}
		for _, r := range rules {
			for _, l := range [][2]*[]string{{&asked.Verbs, &r.Verbs}, {&asked.APIGroups, &r.APIGroups}, {&asked.Resources, &r.Resources},
				{&asked.ResourceNames, &r.ResourceNames}, {&asked.NonResourceURLs, &r.NonResourceURLs}} {
				*l[0] = append(*l[0], *l[1]...)
			}
		}
		for _, l := range []*[]string{&asked.Verbs, &asked.APIGroups, &asked.Resources, &asked.ResourceNames, &asked.NonResourceURLs} {
			slices.Sort(*l)
			*l = slices.Compact(*l)
		}
		check := func(req rbac.Request) {
			allows := func(r rbacv1.PolicyRule) bool { return rbac.RuleAllows(req, &r) }
			if got, want := slices.ContainsFunc(rules, allows), slices.ContainsFunc(shapes, allows); got != want {
				t.Fatalf("%#v: allowed %v, by the shapes %v\nshapes %q\nrules  %q", req, got, want, shapes, rules)
			}
		}
		for _, verb := range asked.Verbs {
			for _, url := range asked.NonResourceURLs {
				check(rbac.Request{Verb: verb, Path: url})
			}
			for _, group := range asked.APIGroups {
				for _, combined := range asked.Resources {
					resource, sub, _ := strings.Cut(combined, "/")
					for _, name := range asked.ResourceNames {
						check(rbac.Request{Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, Name: name, ResourceRequest: true})
					}
				}
			}
		}
	})
}

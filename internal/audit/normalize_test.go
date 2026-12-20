package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// kind-events.jsonl holds real events from the kind cluster, trimmed of
// credential IDs: ServiceAccount kbg-probe/probe running get, list, watch and
// exec on pods, a denied list of secrets, /healthz?verbose, and one list by
// kubernetes-admin impersonating that ServiceAccount.
func loadEvents(t testing.TB) []*auditv1.Event {
	t.Helper()
	f, err := os.Open("testdata/kind-events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []*auditv1.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ev := &auditv1.Event{}
		if err := json.Unmarshal(sc.Bytes(), ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func find(t *testing.T, evs []*auditv1.Event, pred func(*auditv1.Event) bool) []*auditv1.Event {
	t.Helper()
	var out []*auditv1.Event
	for _, ev := range evs {
		if pred(ev) {
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		t.Fatal("fixture event not found")
	}
	return out
}

var probe = rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "kbg-probe", Name: "probe"}

func keyString(k rbac.AccessKey) string {
	if k.NonResourceURL != "" {
		return k.Subject.String() + " " + k.Verb + " " + k.NonResourceURL
	}
	r := k.Resource
	if k.Subresource != "" {
		r += "/" + k.Subresource
	}
	s := k.Subject.String() + " " + k.Verb + " " + k.APIGroup + "/" + r + " ns=" + k.Namespace
	if k.Name != "" {
		s += " name=" + k.Name
	}
	return s
}

func keys(as []Access) []string {
	var out []string
	for _, a := range as {
		out = append(out, keyString(a.Key))
	}
	return out
}

func TestWatchWithTwoStagesCountsOnce(t *testing.T) {
	watch := find(t, loadEvents(t), func(e *auditv1.Event) bool { return e.Verb == "watch" })
	if len(watch) != 2 || watch[0].Stage != auditv1.StageResponseStarted || watch[1].Stage != auditv1.StageResponseComplete {
		t.Fatalf("fixture should hold ResponseStarted then ResponseComplete, got %d events", len(watch))
	}
	n := NewNormalizer("kind", nil, nil, 0)
	o1, a1 := n.Normalize(watch[0])
	o2, a2 := n.Normalize(watch[1])
	if o1 != Counted || len(a1) != 1 || o2 != Duplicate || len(a2) != 0 {
		t.Fatalf("got (%v,%d) then (%v,%d), want one count", o1, len(a1), o2, len(a2))
	}
	if got := keyString(a1[0].Key); got != "ServiceAccount:kbg-probe/probe watch /pods ns=kbg-probe" {
		t.Fatalf("key = %s", got)
	}
}

func TestStageCounting(t *testing.T) {
	ev := func(id string, stage auditv1.Stage) *auditv1.Event {
		return &auditv1.Event{
			AuditID: types.UID("id-" + id), Stage: stage, Verb: "watch", RequestURI: "/api/v1/pods?watch=1",
			User:        userInfo("system:serviceaccount:a:b", "system:serviceaccounts"),
			ObjectRef:   &auditv1.ObjectReference{Resource: "pods"},
			Annotations: map[string]string{DecisionAnnotation: decisionAllow},
		}
	}
	tests := []struct {
		name   string
		events []*auditv1.Event
		want   []Outcome
	}{
		{"open watch counted at ResponseStarted", []*auditv1.Event{ev("1", auditv1.StageResponseStarted)}, []Outcome{Counted}},
		{"complete without started counted", []*auditv1.Event{ev("2", auditv1.StageResponseComplete)}, []Outcome{Counted}},
		{"panic after started is the same request", []*auditv1.Event{ev("3", auditv1.StageResponseStarted), ev("3", auditv1.StagePanic)}, []Outcome{Counted, Duplicate}},
		{"panic alone counted", []*auditv1.Event{ev("4", auditv1.StagePanic)}, []Outcome{Counted}},
		{"RequestReceived ignored", []*auditv1.Event{ev("5", auditv1.StageRequestReceived), ev("5", auditv1.StageResponseComplete)}, []Outcome{Ignored, Counted}},
		{"ResponseStarted delivered twice", []*auditv1.Event{ev("11", auditv1.StageResponseStarted), ev("11", auditv1.StageResponseStarted)}, []Outcome{Counted, Duplicate}},
		{"interleaved requests", []*auditv1.Event{
			ev("6", auditv1.StageResponseStarted), ev("7", auditv1.StageResponseStarted),
			ev("6", auditv1.StageResponseComplete), ev("7", auditv1.StageResponseComplete),
		}, []Outcome{Counted, Counted, Duplicate, Duplicate}},
	}
	for _, tc := range tests {
		n := NewNormalizer("c", nil, nil, 0)
		var got []Outcome
		for _, e := range tc.events {
			o, _ := n.Normalize(e)
			got = append(got, o)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// The pending set survives a restart through the cursor.
	n := NewNormalizer("c", nil, nil, 0)
	n.Normalize(ev("8", auditv1.StageResponseStarted))
	resumed := NewNormalizer("c", nil, n.Pending(), 0)
	if o, _ := resumed.Normalize(ev("8", auditv1.StageResponseComplete)); o != Duplicate {
		t.Errorf("restored pending set: got %v, want Duplicate", o)
	}
	// Eviction can only double count.
	small := NewNormalizer("c", nil, nil, 1)
	small.Normalize(ev("9", auditv1.StageResponseStarted))
	small.Normalize(ev("10", auditv1.StageResponseStarted))
	if o, _ := small.Normalize(ev("9", auditv1.StageResponseComplete)); o != Counted {
		t.Errorf("evicted ID: got %v, want Counted", o)
	}
}

func TestDeniedDropped(t *testing.T) {
	denied := find(t, loadEvents(t), func(e *auditv1.Event) bool { return e.Annotations[DecisionAnnotation] == decisionForbid })
	o, as := NewNormalizer("kind", nil, nil, 0).Normalize(denied[0])
	if o != Denied || len(as) != 0 {
		t.Fatalf("got %v with %v, want Denied with no accesses", o, keys(as))
	}

	allowed403 := &auditv1.Event{
		AuditID: "x", Stage: auditv1.StageResponseComplete, Verb: "create",
		User:           userInfo("alice", "system:authenticated"),
		ObjectRef:      &auditv1.ObjectReference{Resource: "pods", Namespace: "a"},
		ResponseStatus: statusCode(403),
		Annotations:    map[string]string{DecisionAnnotation: decisionAllow},
	}
	if o, as := NewNormalizer("kind", nil, nil, 0).Normalize(allowed403); o != Counted || len(as) != 1 {
		t.Fatalf("403 after allow (admission rejected it): got %v %v, want Counted", o, keys(as))
	}

	noDecision := &auditv1.Event{AuditID: "y", Stage: auditv1.StageResponseComplete, Verb: "get", User: userInfo("bob"), RequestURI: "/api"}
	if o, as := NewNormalizer("kind", nil, nil, 0).Normalize(noDecision); o != Undecided || len(as) != 0 {
		t.Fatalf("event without decision: got %v %v", o, keys(as))
	}
}

func TestImpersonationSplit(t *testing.T) {
	imp := find(t, loadEvents(t), func(e *auditv1.Event) bool { return e.ImpersonatedUser != nil })[0]
	o, as := NewNormalizer("kind", nil, nil, 0).Normalize(imp)
	if o != Counted {
		t.Fatalf("outcome %v", o)
	}
	got := keys(as)
	want := []string{
		// The request is authorized as the impersonated ServiceAccount.
		"ServiceAccount:kbg-probe/probe list /pods ns=kbg-probe",
		// kubernetes-admin needed impersonate on each impersonated attribute; the
		// API server used constrained impersonation, so that verb is credited too.
		"User:kubernetes-admin impersonate /serviceaccounts ns=kbg-probe",
		"User:kubernetes-admin impersonate:serviceaccount authentication.k8s.io/serviceaccounts ns=kbg-probe",
		"User:kubernetes-admin impersonate /groups ns=",
		"User:kubernetes-admin impersonate:serviceaccount authentication.k8s.io/groups ns=",
		"User:kubernetes-admin impersonate /groups ns=",
		"User:kubernetes-admin impersonate:serviceaccount authentication.k8s.io/groups ns=",
		"User:kubernetes-admin impersonate /groups ns=",
		"User:kubernetes-admin impersonate:serviceaccount authentication.k8s.io/groups ns=",
		"User:kubernetes-admin impersonate-on:serviceaccount:list /pods ns=kbg-probe",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Contains(as[0].Groups, "system:serviceaccounts:kbg-probe") {
		t.Errorf("impersonated subject must carry its own groups, got %v", as[0].Groups)
	}
	if !slices.Contains(as[1].Groups, "kubeadm:cluster-admins") {
		t.Errorf("impersonator must carry its own groups, got %v", as[1].Groups)
	}

	// Names are kept for impersonation targets when a resourceNames rule needs them.
	keep := func(_, r, _ string) bool { return r == "serviceaccounts" || r == "groups" || r == "userextras" }
	_, named := NewNormalizer("kind", keep, nil, 0).Normalize(imp)
	if got := keyString(named[1].Key); got != "User:kubernetes-admin impersonate /serviceaccounts ns=kbg-probe name=probe" {
		t.Errorf("named key = %s", got)
	}

	// A legacy impersonation of a user with extras and a UID, where the
	// impersonated request itself was denied: the impersonator's checks passed.
	legacy := &auditv1.Event{
		AuditID: "z", Stage: auditv1.StageResponseComplete, Verb: "get",
		User:             userInfo("ops", "system:authenticated"),
		ImpersonatedUser: impersonated("alice", "u-1", map[string][]string{"scopes": {"view"}}, "devs", "system:authenticated"),
		ObjectRef:        &auditv1.ObjectReference{Resource: "secrets", Namespace: "a", Name: "s"},
		Annotations:      map[string]string{DecisionAnnotation: decisionForbid},
	}
	o, as = NewNormalizer("kind", keep, nil, 0).Normalize(legacy)
	got = keys(as)
	want = []string{
		"User:ops impersonate /users ns=",
		"User:ops impersonate /groups ns= name=devs",
		"User:ops impersonate /groups ns= name=system:authenticated",
		"User:ops impersonate authentication.k8s.io/uids ns=",
		"User:ops impersonate authentication.k8s.io/userextras/scopes ns= name=view",
	}
	if o != Denied || !slices.Equal(got, want) {
		t.Fatalf("got %v\n%s\nwant Denied\n%s", o, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Constrained impersonation of a node is checked on nodes, by node name.
func TestConstrainedNodeImpersonation(t *testing.T) {
	ev := &auditv1.Event{
		Stage: auditv1.StageResponseComplete, Verb: "get", User: userInfo("ops"),
		ImpersonatedUser:       impersonated("system:node:n1", "", nil),
		AuthenticationMetadata: &auditv1.AuthenticationMetadata{ImpersonationConstraint: "impersonate:arbitrary-node"},
		ObjectRef:              &auditv1.ObjectReference{Resource: "pods", Namespace: "a"},
		Annotations:            map[string]string{DecisionAnnotation: decisionAllow},
	}
	want := []string{
		"User:system:node:n1 get /pods ns=a",
		"User:ops impersonate /users ns= name=system:node:n1",
		"User:ops impersonate:arbitrary-node authentication.k8s.io/nodes ns= name=n1",
		"User:ops impersonate-on:arbitrary-node:get /pods ns=a",
	}
	keep := func(_, r, _ string) bool { return r == "users" || r == "nodes" }
	if got := keys(Accesses("kind", ev, keep)); !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestExecImpliesCreate(t *testing.T) {
	exec := find(t, loadEvents(t), func(e *auditv1.Event) bool { return e.ObjectRef != nil && e.ObjectRef.Subresource == "exec" })
	n := NewNormalizer("kind", nil, nil, 0)
	o, as := n.Normalize(exec[0])
	want := []string{
		"ServiceAccount:kbg-probe/probe get /pods/exec ns=kbg-probe",
		"ServiceAccount:kbg-probe/probe create /pods/exec ns=kbg-probe",
	}
	if o != Counted || !slices.Equal(keys(as), want) {
		t.Fatalf("got %v %v, want %v", o, keys(as), want)
	}
	if o, _ := n.Normalize(exec[1]); o != Duplicate {
		t.Fatalf("exec ResponseComplete: got %v, want Duplicate", o)
	}
	for _, sub := range []string{"attach", "portforward"} {
		ev := *exec[0]
		ref := *ev.ObjectRef
		ref.Subresource = sub
		ev.ObjectRef = &ref
		if got := keys(Accesses("kind", &ev, nil)); len(got) != 2 || !strings.Contains(got[1], "create /pods/"+sub) {
			t.Errorf("%s: got %v", sub, got)
		}
	}
	log := *exec[0]
	log.ObjectRef = &auditv1.ObjectReference{Resource: "pods", Subresource: "log", Namespace: "kbg-probe"}
	if got := keys(Accesses("kind", &log, nil)); len(got) != 1 {
		t.Errorf("pods/log implies nothing, got %v", got)
	}
}

// A create's key has the name the authorizer saw: none for an object in the
// body, although the event names it, and the URL's for a subresource or for
// the create that an update of a missing object implies.
func TestCreateKeyHasTheNameTheAuthorizerSaw(t *testing.T) {
	keepAll := func(string, string, string) bool { return true }
	for name, c := range map[string]struct {
		verb, resource, subresource string
		code                        int32
		want                        []string
	}{
		"create":                  {"create", "configmaps", "", 201, []string{"create /configmaps ns=app"}},
		"create of a subresource": {"create", "pods", "eviction", 201, []string{"create /pods/eviction ns=app name=leader"}},
		"update":                  {"update", "configmaps", "", 200, []string{"update /configmaps ns=app name=leader"}},
		"update that created":     {"update", "configmaps", "", 201, []string{"update /configmaps ns=app name=leader", "create /configmaps ns=app name=leader"}},
	} {
		t.Run(name, func(t *testing.T) {
			ev := &auditv1.Event{
				AuditID: "x", Stage: auditv1.StageResponseComplete, Verb: c.verb, User: userInfo("alice"),
				ObjectRef:      &auditv1.ObjectReference{Resource: c.resource, Subresource: c.subresource, Namespace: "app", Name: "leader"},
				ResponseStatus: statusCode(c.code),
				Annotations:    map[string]string{DecisionAnnotation: decisionAllow},
			}
			var want []string
			for _, w := range c.want {
				want = append(want, "User:alice "+w)
			}
			if got := keys(Accesses("kind", ev, keepAll)); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestNonResourceQueryStripped(t *testing.T) {
	hz := find(t, loadEvents(t), func(e *auditv1.Event) bool { return e.ObjectRef == nil })[0]
	if !strings.Contains(hz.RequestURI, "?") {
		t.Fatalf("fixture URI %q has no query", hz.RequestURI)
	}
	_, as := NewNormalizer("kind", nil, nil, 0).Normalize(hz)
	if len(as) != 1 || as[0].Key.NonResourceURL != "/healthz" {
		t.Fatalf("got %v", keys(as))
	}
	for in, want := range map[string]string{
		"/openapi/v3/apis/apps/v1?hash=ABC": "/openapi/v3/apis/apps/v1",
		"/livez":                            "/livez",
		"/version?timeout=32s":              "/version",
		"":                                  "/",
		"/%01?\x04":                         "/\x01",
	} {
		if got := NonResourcePath(in); got != want {
			t.Errorf("NonResourcePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseUser(t *testing.T) {
	tests := map[string]rbac.Subject{
		"system:serviceaccount:kube-system:coredns": {Kind: rbac.KindServiceAccount, Namespace: "kube-system", Name: "coredns"},
		"system:serviceaccount:a:b:c":               {Kind: rbac.KindUser, Name: "system:serviceaccount:a:b:c"},
		"system:serviceaccount:a":                   {Kind: rbac.KindUser, Name: "system:serviceaccount:a"},
		"system:serviceaccount::b":                  {Kind: rbac.KindUser, Name: "system:serviceaccount::b"},
		"system:serviceaccounts:a":                  {Kind: rbac.KindUser, Name: "system:serviceaccounts:a"},
		"system:node:worker-1":                      {Kind: rbac.KindUser, Name: "system:node:worker-1"},
		"alice@example.com":                         {Kind: rbac.KindUser, Name: "alice@example.com"},
	}
	for in, want := range tests {
		if got := ParseUser(in); got != want {
			t.Errorf("ParseUser(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestFixtureRun(t *testing.T) {
	n := NewNormalizer("kind", nil, nil, 0)
	counts := map[string]int{}
	outcomes := map[Outcome]int{}
	for _, ev := range loadEvents(t) {
		o, as := n.Normalize(ev)
		outcomes[o]++
		for _, a := range as {
			if a.Key.Subject == probe {
				counts[keyString(a.Key)]++
			}
		}
	}
	want := map[string]int{
		"ServiceAccount:kbg-probe/probe list /pods ns=kbg-probe":        3,
		"ServiceAccount:kbg-probe/probe get /pods ns=kbg-probe":         2,
		"ServiceAccount:kbg-probe/probe watch /pods ns=kbg-probe":       1,
		"ServiceAccount:kbg-probe/probe get /pods/exec ns=kbg-probe":    1,
		"ServiceAccount:kbg-probe/probe create /pods/exec ns=kbg-probe": 1,
		"ServiceAccount:kbg-probe/probe get /healthz":                   1,
	}
	if len(counts) != len(want) {
		t.Errorf("got %v", counts)
	}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("%s: got %d, want %d", k, counts[k], v)
		}
	}
	if outcomes[Counted] != 8 || outcomes[Duplicate] != 2 || outcomes[Denied] != 1 {
		t.Errorf("outcomes = %v", outcomes)
	}
}

// A server-side apply that created a ConfigMap, logged by k3s v1.37. It is
// the request's only event: the second check, for create, left no trace.
const appliedEvent = `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"31d83fcb-5b8e-456e-a72c-d4ea8ad3ac8c","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/demo/configmaps/applied?fieldManager=kubectl&fieldValidation=Strict&force=false","verb":"patch","user":{"username":"system:serviceaccount:demo:excess","groups":["system:serviceaccounts","system:serviceaccounts:demo","system:authenticated"]},"objectRef":{"resource":"configmaps","namespace":"demo","name":"applied","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":201},"requestReceivedTimestamp":"2026-12-15T20:36:31.432660Z","stageTimestamp":"2026-12-15T20:36:31.442522Z","annotations":{"authorization.k8s.io/decision":"allow"}}`

func TestPatchOrUpdateThatCreatesCountsAsCreate(t *testing.T) {
	const on = "ServiceAccount:demo/excess %s /configmaps ns=demo"
	for name, c := range map[string]struct {
		change func(*auditv1.Event)
		want   []string
	}{
		"apply of a new object":    {func(*auditv1.Event) {}, []string{"patch", "create"}},
		"update of a new object":   {func(e *auditv1.Event) { e.Verb = "update" }, []string{"update", "create"}},
		"patch of an existing one": {func(e *auditv1.Event) { e.ResponseStatus = statusCode(200) }, []string{"patch"}},
		"patch of a missing one":   {func(e *auditv1.Event) { e.ResponseStatus = statusCode(404) }, []string{"patch"}},
		"code lost with the line":  {func(e *auditv1.Event) { e.ResponseStatus = nil }, []string{"patch", "create"}},
		"denied":                   {func(e *auditv1.Event) { e.Annotations[DecisionAnnotation] = decisionForbid }, nil},
		"plain create":             {func(e *auditv1.Event) { e.Verb = "create" }, []string{"create"}},
	} {
		t.Run(name, func(t *testing.T) {
			ev, outcome := Decode([]byte(appliedEvent), time.Time{})
			if outcome != Whole {
				t.Fatalf("decoded as %v", outcome)
			}
			c.change(ev)
			var want []string
			for _, verb := range c.want {
				want = append(want, strings.Replace(on, "%s", verb, 1))
			}
			if got := keys(Accesses("k3s", ev, nil)); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// The API server logs a request that failed authentication once, at
// ResponseStarted with code 401 and no user, before any authorizer runs.
func TestFailedAuthenticationIsUnauthenticated(t *testing.T) {
	failed := func(id string) *auditv1.Event {
		return &auditv1.Event{
			AuditID: types.UID(id), Stage: auditv1.StageResponseStarted, Verb: "watch", RequestURI: "/api/v1/configmaps?watch=true",
			ObjectRef: &auditv1.ObjectReference{Resource: "configmaps"}, ResponseStatus: &metav1.Status{Code: 401},
		}
	}
	watch := &auditv1.Event{
		AuditID: "watch", Stage: auditv1.StageResponseStarted, Verb: "watch", RequestURI: "/api/v1/pods?watch=1",
		User: userInfo("system:serviceaccount:a:b"), ObjectRef: &auditv1.ObjectReference{Resource: "pods"},
		Annotations: map[string]string{DecisionAnnotation: decisionAllow},
	}
	n := NewNormalizer("c", nil, nil, 1)
	if o, a := n.Normalize(watch); o != Counted || len(a) != 1 {
		t.Fatalf("watch: got %v with %d accesses", o, len(a))
	}
	for i := range 3 {
		if o, a := n.Normalize(failed(fmt.Sprint(i))); o != Unauthenticated || len(a) != 0 {
			t.Errorf("failed authentication: got %v with %d accesses, want Unauthenticated", o, len(a))
		}
	}
	// A failed authentication is never in flight, so it does not push the
	// open watch out of the pending set.
	watch.Stage = auditv1.StageResponseComplete
	if o, _ := n.Normalize(watch); o != Duplicate {
		t.Errorf("watch completed after failed authentications: got %v, want Duplicate", o)
	}

	// A 401 the authorizer decided on, or one with a user, is a request.
	decided := failed("decided")
	decided.User = userInfo("system:serviceaccount:a:b")
	decided.Annotations = map[string]string{DecisionAnnotation: decisionAllow}
	withUser := failed("user")
	withUser.User = userInfo("system:serviceaccount:a:b")
	for name, ev := range map[string]*auditv1.Event{"decided": decided, "with a user": withUser} {
		if o, _ := NewNormalizer("c", nil, nil, 0).Normalize(ev); o == Unauthenticated {
			t.Errorf("%s: got Unauthenticated", name)
		}
	}
}

// BenchmarkAccesses is the normalizer's time per event of the kind fixture,
// names kept, as the collector runs with an RBAC snapshot: keys is Accesses
// alone, and line is each line as the collector reads it, decoded and
// normalized.
func BenchmarkAccesses(b *testing.B) {
	data, err := os.ReadFile("testdata/kind-events.jsonl")
	if err != nil {
		b.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	evs := loadEvents(b)
	keep := func(string, string, string) bool { return true }
	perEvent := func(b *testing.B) {
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(evs)), "ns/event")
	}
	b.Run("keys", func(b *testing.B) {
		for b.Loop() {
			for _, ev := range evs {
				Accesses("kind", ev, keep)
			}
		}
		perEvent(b)
	})
	b.Run("line", func(b *testing.B) {
		at := time.Unix(0, 0)
		for b.Loop() {
			n := NewNormalizer("kind", keep, nil, 0)
			for _, line := range lines {
				if ev, _ := Decode(line, at); ev != nil {
					n.Normalize(ev)
				}
			}
		}
		perEvent(b)
	})
}

// storable reports whether a store and a JSON report can hold s as it is.
func storable(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// keyStrings are the strings of a key that come from the event.
func keyStrings(k rbac.AccessKey) []string {
	return []string{k.Subject.Name, k.Subject.Namespace, k.Verb, k.APIGroup, k.Resource, k.Subresource, k.Namespace, k.Name, k.NonResourceURL}
}

// A request path is keyed decoded, as RBAC matches it, and a byte of it that
// is not text is escaped as %XX. /api/%ff and /api/%fe stay two keys.
func TestNonResourceKeysAreText(t *testing.T) {
	for in, want := range map[string]string{
		"/api/%ff":        "/api/%FF",
		"/api/%fe":        "/api/%FE",
		"/api/%00":        "/api/%00",
		"/openapi/%c3%28": "/openapi/%C3(",
		"/api/%76%31":     "/api/v1",
		"/api/caf%C3%A9":  "/api/café",
		"/api/\x00?x=1":   "/api/%00",
	} {
		ev := &auditv1.Event{
			AuditID: "x", Stage: auditv1.StageResponseComplete, Verb: "get", RequestURI: in, User: userInfo("alice"),
			Annotations: map[string]string{DecisionAnnotation: decisionAllow},
		}
		as := Accesses("kind", ev, nil)
		if len(as) != 1 || as[0].Key.NonResourceURL != want {
			t.Errorf("%q: got %q, want %q", in, keys(as), want)
		}
	}
}

// Every string of every key and every group is text, whichever field of the
// event held a NUL.
func TestKeyFieldsAreText(t *testing.T) {
	keepAll := func(string, string, string) bool { return true }
	base := func() *auditv1.Event {
		return &auditv1.Event{
			AuditID: "x", Stage: auditv1.StageResponseComplete, Verb: "get", User: userInfo("alice", "dev"),
			ObjectRef:   &auditv1.ObjectReference{Resource: "configmaps", Namespace: "app", Name: "cm"},
			Annotations: map[string]string{DecisionAnnotation: decisionAllow},
		}
	}
	for name, c := range map[string]struct {
		edit func(*auditv1.Event)
		want []string
	}{
		"user name": {func(ev *auditv1.Event) { ev.User.Username = "al\x00ice" },
			[]string{"User:al%00ice get /configmaps ns=app name=cm"}},
		"service account": {func(ev *auditv1.Event) { ev.User.Username = "system:serviceaccount:a\x00:b" },
			[]string{"ServiceAccount:a%00/b get /configmaps ns=app name=cm"}},
		"namespace": {func(ev *auditv1.Event) { ev.ObjectRef.Namespace = "ap\x00p" },
			[]string{"User:alice get /configmaps ns=ap%00p name=cm"}},
		"object name": {func(ev *auditv1.Event) { ev.ObjectRef.Name = "c\x00m" },
			[]string{"User:alice get /configmaps ns=app name=c%00m"}},
		"impersonation extra key": {func(ev *auditv1.Event) {
			ev.ImpersonatedUser = impersonated("bob", "", map[string][]string{"scope\x00": {"v\x00"}})
		}, []string{
			"User:bob get /configmaps ns=app name=cm",
			"User:alice impersonate /users ns= name=bob",
			"User:alice impersonate authentication.k8s.io/userextras/scope%00 ns= name=v%00",
		}},
		"impersonated uid and group": {func(ev *auditv1.Event) { ev.ImpersonatedUser = impersonated("bob", "u\x00id", nil, "o\x00ps") }, []string{
			"User:bob get /configmaps ns=app name=cm",
			"User:alice impersonate /users ns= name=bob",
			"User:alice impersonate /groups ns= name=o%00ps",
			"User:alice impersonate authentication.k8s.io/uids ns= name=u%00id",
		}},
		"impersonation constraint": {func(ev *auditv1.Event) {
			ev.ImpersonatedUser = impersonated("system:node:n1", "", nil)
			ev.AuthenticationMetadata = &auditv1.AuthenticationMetadata{ImpersonationConstraint: "impersonate:arbitrary-node\x00"}
		}, []string{
			"User:system:node:n1 get /configmaps ns=app name=cm",
			"User:alice impersonate /users ns= name=system:node:n1",
			"User:alice impersonate:arbitrary-node%00 authentication.k8s.io/nodes ns= name=n1",
			"User:alice impersonate-on:arbitrary-node%00:get /configmaps ns=app name=cm",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			ev := base()
			c.edit(ev)
			as := Accesses("kind", ev, keepAll)
			if got := keys(as); !slices.Equal(got, c.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}

	ev := base()
	ev.User.Groups = []string{"dev", "o\x00ps"}
	as := Accesses("kind", ev, keepAll)
	if len(as) != 1 || !slices.Equal(as[0].Groups, []string{"dev", "o%00ps"}) {
		t.Errorf("groups %q, want [dev o%%00ps]", as[0].Groups)
	}
	if !slices.Equal(ev.User.Groups, []string{"dev", "o\x00ps"}) {
		t.Errorf("the event's groups changed to %q", ev.User.Groups)
	}
}

// Every key of the recorded events is text already, so none changes.
func TestFixtureKeysAreText(t *testing.T) {
	keepAll := func(string, string, string) bool { return true }
	n := NewNormalizer("kind", keepAll, nil, 0)
	for _, ev := range loadEvents(t) {
		_, as := n.Normalize(ev)
		for _, a := range as {
			for _, s := range append(keyStrings(a.Key), a.Groups...) {
				if !storable(s) || Text(s) != s {
					t.Errorf("fixture key %s holds %q", keyString(a.Key), s)
				}
			}
		}
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"":              "",
		"café":          "café",
		"\uFFFD":        "\uFFFD",
		"a%00b":         "a%00b",
		"\x00":          "%00",
		"\xff\xfe":      "%FF%FE",
		"\xc3(":         "%C3(",
		"\xed\xa0\x80x": "%ED%A0%80x",
		"é\x00é":        "é%00é",
	} {
		if got := Text(in); got != want || !storable(got) {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	} // a NUL or a byte that is not UTF-8 at every position of a word and its tail
	for _, bad := range []byte{0x00, 0x80, 0xff} {
		for i := range 19 {
			b := []byte(strings.Repeat("a", 19))
			b[i] = bad
			if isText(string(b)) {
				t.Errorf("isText(%q) = true", b)
			}
		}
	}
}

package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

var t0 = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

// expect checks the status of the check called name, that it says each of
// words, and that one that did not pass says what to do.
func expect(t *testing.T, checks []Check, name string, s Status, words ...string) {
	t.Helper()
	i := slices.IndexFunc(checks, func(c Check) bool { return c.Name == name })
	if i < 0 {
		t.Errorf("there is no check %q in %+v", name, checks)
		return
	}
	c := checks[i]
	if c.Status != s || (c.Fix == "") != (s == Pass) {
		t.Errorf("%s: %s %s (%s), want %s", name, c.Status, c.Found, c.Fix, s)
	}
	for _, w := range words {
		if !strings.Contains(c.Found+"\n"+c.Fix, w) {
			t.Errorf("%s says %q and %q, without %q", name, c.Found, c.Fix, w)
		}
	}
}

func object(name string, dated bool) metav1.ObjectMeta {
	m := metav1.ObjectMeta{Name: name, UID: "uid-of-it"}
	if dated {
		m.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kubectl"}}
	}
	return m
}

// api is a cluster whose identity may not list the resources in denied.
func api(dated map[string]bool, denied ...string) *fake.Clientset {
	var objects []runtime.Object
	for name, d := range dated {
		objects = append(objects, &rbacv1.ClusterRole{ObjectMeta: object(name, d)})
	}
	cs := fake.NewClientset(objects...)
	cs.PrependReactor("create", "selfsubjectreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.SelfSubjectReview{Status: authenticationv1.SelfSubjectReviewStatus{UserInfo: authenticationv1.UserInfo{Username: "alice"}}}, nil
	})
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r := a.(k8stesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = r.Spec.ResourceAttributes.Verb == "list" && r.Spec.ResourceAttributes.Namespace == "" && !slices.Contains(denied, r.Spec.ResourceAttributes.Resource)
		return true, r, nil
	})
	return cs
}

func TestCluster(t *testing.T) {
	ctx := t.Context()
	both := map[string]bool{"cluster-admin": true, "view": true}
	checks, uid := Cluster(ctx, api(both))
	expect(t, checks, "API", Pass, "alice")
	expect(t, checks, "permissions", Pass, "workloads")
	expect(t, checks, "managedFields", Pass, "2 RBAC objects")
	if uid != "uid-of-it" {
		t.Errorf("the cluster's identity is %q", uid)
	}

	checks, uid = Cluster(ctx, api(both, "roles", "pods"))
	expect(t, checks, "permissions", Fail, "alice may not list roles in every namespace", "kubectl create clusterrole")
	if len(checks) != 2 || uid != "" {
		t.Errorf("RBAC that may not be listed gives %+v and identity %q", checks, uid)
	}
	checks, _ = Cluster(ctx, api(both, "pods", "cronjobs"))
	expect(t, checks, "permissions", Warn, "not cronjobs, pods", "a monthly CronJob needs can read Unused. The chart grants them.", "whose pods started before the window")
	expect(t, checks, "managedFields", Pass)
	checks, _ = Cluster(ctx, api(both, "pods", "replicasets", "jobs")) // the chart's default
	expect(t, checks, "permissions", Warn, "not pods, replicasets, jobs", "Without them a report does not say whose pods", "ui.enabled or publishSnapshot")

	checks, _ = Cluster(ctx, api(map[string]bool{"cluster-admin": false, "view": true}))
	expect(t, checks, "managedFields", Warn, "1 of 2", "ClusterRole cluster-admin")
	checks, _ = Cluster(ctx, api(map[string]bool{"cluster-admin": false}))
	expect(t, checks, "managedFields", Fail, "nothing reads Unused")
	checks, _ = Cluster(ctx, api(nil))
	expect(t, checks, "managedFields", Fail, "no RBAC object")

	down := api(both)
	down.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	checks, _ = Cluster(ctx, down)
	expect(t, checks, "API", Fail, "connection refused")
	if len(checks) != 1 {
		t.Errorf("an API that does not answer gives %+v", checks)
	}
	half := api(both)
	half.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("too many requests")
	})
	checks, _ = Cluster(ctx, half)
	expect(t, checks, "managedFields", Fail, "too many requests")
}

// event is a request to get a pod, at t0 plus at.
func event(at time.Duration) *auditv1.Event {
	return &auditv1.Event{Level: auditv1.LevelMetadata, Stage: auditv1.StageResponseComplete, Verb: "get", RequestURI: "/api/v1/namespaces/shop/pods/a",
		User:           authenticationv1.UserInfo{Username: "alice", Groups: []string{"system:authenticated"}},
		ObjectRef:      &auditv1.ObjectReference{Resource: "pods", Namespace: "shop", Name: "a", APIVersion: "v1"},
		StageTimestamp: metav1.NewMicroTime(t0.Add(at)), Annotations: map[string]string{"authorization.k8s.io/decision": "allow"}}
}

func sample(events ...*auditv1.Event) Sample { return Sample{Events: events} }

func with(ev *auditv1.Event, change func(*auditv1.Event)) *auditv1.Event {
	change(ev)
	return ev
}

func TestLog(t *testing.T) {
	const name = "audit.log"
	undecided := func(ev *auditv1.Event) { ev.Annotations = nil }
	good := Log(name, sample(event(0), event(-time.Second), event(time.Second)), t0.Add(4*time.Second))
	expect(t, good, "audit log", Pass, "3 events", "3s ago")
	expect(t, good, "decisions", Pass, "3 of 3")
	expect(t, good, "event times", Pass)

	expect(t, Log(name, Sample{}, t0), "audit log", Fail, "no audit event")
	expect(t, Log(name, Sample{Malformed: 7}, t0), "audit log", Fail, "7 lines")
	expect(t, Log(name, Sample{Events: []*auditv1.Event{event(0)}, Malformed: 2}, t0), "audit log", Fail, "2 of 3 lines")
	expect(t, Log(name, sample(event(0)), t0.Add(3*time.Hour)), "audit log", Warn, "3h ago")

	received := func(ev *auditv1.Event) { ev.Stage = auditv1.StageRequestReceived }
	expect(t, Log(name, sample(with(event(0), received), with(event(1), received)), t0), "decisions", Fail, "2 at stage RequestReceived")
	expect(t, Log(name, sample(with(event(0), undecided)), t0), "decisions", Fail, "1 without an authorizer decision")
	expect(t, Log(name, sample(event(0), with(event(1), undecided), with(event(2), undecided)), t0), "decisions", Fail, "2 of 3 events carry no authorizer decision")
	expect(t, Log(name, sample(event(0), event(1), with(event(2), undecided)), t0), "decisions", Pass, "2 of 3")

	expect(t, Log(name, sample(event(0), event(time.Hour), event(1)), t0), "event times", Fail, "1 of 3 events are dated in the future", "13:00")
	expect(t, Log(name, sample(event(0), event(-time.Hour), event(1)), t0), "event times", Warn, "1 of 3 events")
	expect(t, Log(name, sample(event(-time.Hour), event(0), event(1)), t0), "event times", Pass)
}

func TestSampleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if _, err := SampleFile(path); err == nil {
		t.Error("a file that is not there gives a sample")
	}
	line, err := json.Marshal(event(0))
	if err != nil {
		t.Fatal(err)
	}
	many := sampleBytes/(len(line)+1) + 100
	data := strings.Repeat(string(line)+"\n", many) + "not an event\n\n" + string(line[:20])
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := SampleFile(path)
	if err != nil || s.Malformed != 1 || len(s.Events) < many-200 || len(s.Events) >= many {
		t.Errorf("a log of %d events above the limit gives %d and %d malformed, %v", many, len(s.Events), s.Malformed, err)
	}
	if err := os.WriteFile(path, []byte(data[len(data)-2*len(line):]), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := SampleFile(path); err != nil || len(s.Events) != 1 {
		t.Errorf("a short log gives %d events, %v", len(s.Events), err)
	}
}

type pages struct {
	list []source.Page
	err  error
	got  int
}

func (p *pages) Search(_ context.Context, start, end int64, token string) (source.Page, error) {
	if end-start != sampleSpan.Milliseconds() || token != fmt.Sprint(p.got) && p.got > 0 {
		return source.Page{}, fmt.Errorf("searched %d to %d after %q", start, end, token)
	}
	if p.got == len(p.list) {
		return source.Page{}, p.err
	}
	p.got++
	return p.list[p.got-1], nil
}

func TestSampleSearch(t *testing.T) {
	line, err := json.Marshal(event(0))
	if err != nil {
		t.Fatal(err)
	}
	record := source.Page{Records: []source.Record{{Message: string(line)}, {Message: "x"}}}
	first := record
	first.Next = "1"
	s, err := SampleSearch(t.Context(), &pages{list: []source.Page{first, record}}, t0, 0)
	if err != nil || len(s.Events) != 2 || s.Malformed != 2 {
		t.Errorf("two pages give %d events and %d malformed, %v", len(s.Events), s.Malformed, err)
	}
	if _, err := SampleSearch(t.Context(), &pages{err: errors.New("AccessDenied")}, t0, 0); err == nil {
		t.Error("a refused search gives a sample")
	}
	endless := make([]source.Page, samplePages+5)
	for i := range endless {
		endless[i] = source.Page{Next: fmt.Sprint(i + 1)}
	}
	p := &pages{list: endless}
	if _, err := SampleSearch(t.Context(), p, t0, 0); err != nil || p.got != samplePages {
		t.Errorf("a search without end asked %d times, %v", p.got, err)
	}
}

func policy(t *testing.T, rules string) *auditpolicy.Policy {
	t.Helper()
	p, err := auditpolicy.Parse([]byte("apiVersion: audit.k8s.io/v1\nkind: Policy\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicy(t *testing.T) {
	for _, c := range []struct {
		rules string
		want  Status
		says  string
	}{
		{"omitStages: [RequestReceived]\nrules: [{level: Request, verbs: [create]}, {level: Metadata}]", Pass, "2 rules"},
		{"rules: [{level: None, resources: [{resources: [secrets]}]}, {level: Metadata}]", Warn, "but not what these of its 2 rules match: rules[0] (level None)"},
		{"rules: [{level: Metadata, omitStages: [ResponseComplete], users: [bob]}, {level: Metadata}]", Warn, "rules[0] (without the stage ResponseComplete)"},
		{"rules: [{level: None, verbs: [get, list, watch]}, {level: Metadata}]", Warn, "does not log get, list, watch"},
		{"rules: [{level: Metadata, namespaces: [shop]}]", Fail, "neither reads nor writes"},
		{"omitStages: [ResponseComplete]\nrules: [{level: Metadata}]", Warn, "create, update, patch, delete, deletecollection"},
		{"rules: [{level: Metadata, userGroups: ['system:authenticated']}]", Warn, "no last rule"},
	} {
		checks := Policy(policy(t, c.rules), Sample{})
		expect(t, checks, "audit policy", c.want, c.says)
		if len(checks) != 1 {
			t.Errorf("%s: without a sample there is nothing to compare: %+v", c.rules, checks)
		}
	}

	anonymous := with(event(0), func(ev *auditv1.Event) { ev.User.Username = "" })
	all := policy(t, "rules: [{level: Metadata}]")
	expect(t, Policy(all, sample(event(0), event(1), anonymous)), "policy in force", Pass, "2 events")
	expect(t, Policy(policy(t, "rules: [{level: Request, verbs: [get]}, {level: Metadata}]"), sample(event(0))), "policy in force", Fail,
		"get pods by alice", "logged at level Metadata", "rules[0] has level Request")
	expect(t, Policy(policy(t, "rules: [{level: Metadata, verbs: [list]}]"), sample(event(0))), "policy in force", Fail, "no rule matches it")
	started := with(event(0), func(ev *auditv1.Event) { ev.Stage = auditv1.StageRequestReceived })
	expect(t, Policy(policy(t, "omitStages: [RequestReceived]\nrules: [{level: Metadata}]"), sample(event(0), started)), "policy in force", Fail,
		"1 of 2 events", "omits the stage RequestReceived")
}

func TestDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rbac.db")
	check := func(d Database, now time.Time) []Check {
		d.Target, d.Cluster = path, "prod"
		return d.Check(t.Context(), now)
	}
	expect(t, check(Database{}, t0), "database", Warn, "does not exist yet")

	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	flush := func(cluster string, w rbac.Window) {
		t.Helper()
		w.Cluster, w.ClusterUID = cluster, "uid"
		if err := st.Flush(t.Context(), nil, w, rbac.Cursor{}); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, check(Database{}, t0), "recorded usage", Warn, "nothing is recorded", "Start collect")
	span := rbac.Span{First: t0, Last: t0.Add(time.Hour)}
	good := rbac.Window{Start: t0, End: t0.Add(time.Hour), EventsSeen: 10, EventsCounted: 10, NamedResources: []rbac.NamedResource{{Resource: "pods"}},
		Seen: map[string]rbac.Span{"verb:get": span, "verb:list": span, "verb:watch": span}}
	flush("other", good)
	expect(t, check(Database{}, t0), "recorded usage", Warn, "It has clusters other")
	flush("prod", good)
	now := t0.Add(time.Hour + time.Minute)
	checks := check(Database{ClusterUID: "uid"}, now)
	expect(t, checks, "database", Pass)
	expect(t, checks, "recorded usage", Pass, "10 requests", "over 1h", "1m ago")
	expect(t, check(Database{ClusterUID: "another"}, now), "recorded usage", Fail, "another cluster")
	expect(t, check(Database{}, now.Add(2*time.Hour)), "recorded usage", Warn, "2h1m ago")
	expect(t, check(Database{}, t0), "recorded usage", Fail, "in the future")
	flush("prod", rbac.Window{EventsSeen: 90, EventsUndecided: 90})
	expect(t, check(Database{}, now), "recorded usage", Fail, "90 of 100 events carry no authorizer decision")

	path = filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(path, []byte("this is not a database, whatever its name says"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, check(Database{}, t0), "database", Fail, "cannot be read")
	for _, path = range []string{"postgres://user:hunter2@127.0.0.1/db", "postgres://user@127.0.0.1/db?password=hunter2", "postgres://user:hunter2@[::1/db"} {
		checks := check(Database{}, t0)
		expect(t, checks, "database", Fail, "the database URL")
		if strings.Contains(checks[0].Found, "hunter2") {
			t.Errorf("the password is printed: %s", checks[0].Found)
		}
	}
}

// certify writes a certificate for names that ends at until, with its key.
func certify(t *testing.T, until time.Time, names ...string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: t0.Add(-time.Hour), NotAfter: until, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for path, b := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

func TestWebhook(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	h := Webhook{Listen: ":" + port}
	h.CertFile, h.KeyFile = certify(t, t0.Add(90*24*time.Hour), "krg.example.com")
	h.ClientCAFile = h.CertFile
	checks := h.Check(t.Context(), t0)
	expect(t, checks, "certificate", Pass, "krg.example.com")
	expect(t, checks, "callers", Pass)
	expect(t, checks, "webhook", Pass, "127.0.0.1:"+port)

	h.ClientCAFile = ""
	expect(t, h.Check(t.Context(), t0), "callers", Warn, "forged")
	h.ClientCAFile = h.KeyFile
	expect(t, h.Check(t.Context(), t0), "callers", Fail, "no certificate")
	h.CertFile, h.KeyFile = certify(t, t0.Add(48*time.Hour), "krg.example.com")
	expect(t, h.Check(t.Context(), t0), "certificate", Warn, "Renew")
	expect(t, h.Check(t.Context(), t0.Add(72*time.Hour)), "certificate", Fail, "not now")
	h.CertFile, h.KeyFile = certify(t, t0.Add(48*time.Hour))
	expect(t, h.Check(t.Context(), t0), "certificate", Fail, "no DNS name")
	h.KeyFile = h.ClientCAFile
	expect(t, h.Check(t.Context(), t0), "certificate", Fail, "cannot be used")

	l.Close()
	plain := Webhook{Listen: "0.0.0.0:" + port, InsecureHTTP: true}
	checks = plain.Check(t.Context(), t0)
	expect(t, checks, "certificate", Warn, "plain HTTP")
	expect(t, checks, "webhook", Warn, "nothing listens on 127.0.0.1:"+port)
}

func TestPod(t *testing.T) {
	memory := filepath.Join(t.TempDir(), "memory.max")
	limit := func(s string) {
		if err := os.WriteFile(memory, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(100 << 20))
	limit("134217728\n")
	expect(t, Pod("prod", "postgres://db/krg", memory), "chart values", Pass)
	expect(t, Pod("default", "/data/kuberbacguard.db", memory), "chart values", Pass)
	expect(t, Pod("default", "postgres://db/krg", memory), "chart values", Warn, `cluster is "default"`)
	limit("104857600")
	expect(t, Pod("prod", "", memory), "chart values", Warn, "goMemLimit is 100 MiB", "limits.memory 100 MiB")
	debug.SetMemoryLimit(math.MaxInt64)
	expect(t, Pod("prod", "", memory), "chart values", Warn, "goMemLimit is not set")
	limit("max\n")
	expect(t, Pod("prod", "", memory), "chart values", Pass)
}

func TestWrite(t *testing.T) {
	var b strings.Builder
	checks := []Check{pass("API", "it answers"), warn("audit log", "old", "one\ntwo"), fail("database", "gone", "find it")}
	if err := Write(&b, checks); err != nil {
		t.Fatal(err)
	}
	want := `PASS  API        it answers
WARN  audit log  old
                 one
                 two
FAIL  database   gone
                 find it

1 passed, 1 to look at, 1 failed
`
	if b.String() != want || Failed(checks) != 1 {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

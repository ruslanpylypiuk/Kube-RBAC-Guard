package ui

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

var excessSA = rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}

// planInputs are inputs over the fixture's RBAC, from t0 to end, in which
// demo/excess made the requests given.
func planInputs(t *testing.T, end time.Time, usage ...rbac.Usage) Inputs {
	t.Helper()
	snap, err := rbactest.ParseSnapshot([]byte(snapshotYAML))
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Cluster: "kind", Snapshot: snap, Usage: usage, At: end,
		Window: rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: end, EventsSeen: int64(len(usage)), EventsCounted: int64(len(usage))})}
}

func planURL(subject, idle string) string {
	q := url.Values{"subject": {subject}}
	if idle != "" {
		q.Set("idle", idle)
	}
	return "/api/v1/plan?" + q.Encode()
}

// plannedVerbs fetches the plan and returns, from the YAML as kubectl would
// read it, the verbs of the Role it creates for demo/excess.
func plannedVerbs(t *testing.T, h http.Handler, idle string) []string {
	t.Helper()
	w := get(h, planURL(excessSA.String(), idle))
	if w.Code != http.StatusOK {
		t.Fatalf("idle %q: %d %s", idle, w.Code, w.Body)
	}
	snap, err := kube.ParseSnapshot(w.Body.Bytes())
	if err != nil {
		t.Fatalf("idle %q: the plan is not YAML kubectl reads: %v\n%s", idle, err, w.Body)
	}
	if len(snap.Roles) != 1 || len(snap.RoleBindings) != 1 || len(snap.ClusterRoles)+len(snap.ClusterRoleBindings) != 0 {
		t.Fatalf("idle %q: objects %+v", idle, snap)
	}
	var verbs []string
	for _, r := range snap.Roles[0].Rules {
		verbs = append(verbs, r.Verbs...)
	}
	slices.Sort(verbs)
	return verbs
}

func TestPlanIsTheYAMLToApply(t *testing.T) {
	s, _ := newServer(auth.None{}, static(planInputs(t, t0.Add(time.Hour), use(excessSA, "get", "pods", "demo"))))
	w := get(s.Handler(), planURL("ServiceAccount:demo/excess", ""))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/yaml; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v\n%s", w.Code, w.Header(), w.Body)
	}
	_, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
	if err != nil || params["filename"] != "kbg-sa-demo.excess.yaml" {
		t.Fatalf("Content-Disposition %q: %v", w.Header().Get("Content-Disposition"), err)
	}
	body := w.Body.String()
	// the steps read the file the page saves
	if !strings.Contains(body, "kubectl apply -f kbg-sa-demo.excess.yaml -l") || !strings.Contains(body, "kubectl patch rolebinding/excess -n demo") {
		t.Errorf("steps:\n%s", body)
	}
	snap, err := kube.ParseSnapshot(w.Body.Bytes())
	if err != nil {
		t.Fatalf("not YAML kubectl reads: %v\n%s", err, body)
	}
	if len(snap.Roles) != 1 || len(snap.RoleBindings) != 1 {
		t.Fatalf("objects %+v", snap)
	}
	role, rb := snap.Roles[0], snap.RoleBindings[0]
	if role.Name != "kbg-sa-demo.excess" || role.Namespace != "demo" || rb.Name != role.Name || rb.RoleRef.Name != role.Name ||
		len(rb.Subjects) != 1 || rb.Subjects[0].Name != "excess" || rb.Subjects[0].Namespace != "demo" {
		t.Errorf("role %+v, binding %+v", role.ObjectMeta, rb)
	}
	if len(role.Rules) != 1 || strings.Join(role.Rules[0].Verbs, ",") != "get" || strings.Join(role.Rules[0].Resources, ",") != "pods" {
		t.Errorf("rules %+v", role.Rules)
	}
}

// The plan follows the page's idle threshold: a permission last used before
// it is dropped, as the page calls it unused.
func TestPlanFollowsTheIdleThreshold(t *testing.T) {
	end := t0.Add(10 * 24 * time.Hour)
	at := func(u rbac.Usage, last time.Time) rbac.Usage { u.LastSeen = last; return u }
	in := planInputs(t, end, at(use(excessSA, "get", "pods", "demo"), t0.Add(24*time.Hour)), at(use(excessSA, "list", "pods", "demo"), end.Add(-time.Hour)))
	s, _ := newServer(auth.None{}, static(in))
	h := s.Handler()
	if got := plannedVerbs(t, h, ""); strings.Join(got, ",") != "get,list" {
		t.Errorf("whole window: verbs %v, want get,list", got)
	}
	if got := plannedVerbs(t, h, "3d"); strings.Join(got, ",") != "list" {
		t.Errorf("idle 3d: verbs %v, want list", got)
	}
	if got := plannedVerbs(t, h, "7d"); strings.Join(got, ",") != "list" {
		t.Errorf("idle 7d: verbs %v, want list", got)
	}
}

// An exception counts in the next plan, with each threshold, as soon as it is
// written, and its removal too: a plan kept from before it would take away
// what it keeps.
func TestPlanFollowsAnExceptionAtOnce(t *testing.T) {
	s, _, reads := exceptionServer(t, auth.None{}, collected(t))
	h := s.Handler()
	wants := func(when, verbs string) {
		t.Helper()
		for _, idle := range []string{"", "3d", "", "3d"} {
			if got := strings.Join(plannedVerbs(t, h, idle), ","); got != verbs {
				t.Errorf("%s, idle %q: the plan keeps %s, want %s", when, idle, got, verbs)
			}
		}
	}
	wants("before the exception", "get")
	if w := send(h, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	wants("with the exception", "delete,get")
	if w := send(h, "DELETE", "/api/v1/exceptions/"+listed(t, h)[0].ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	wants("without it again", "get")
	if n := reads.Load(); n != 1 {
		t.Errorf("%d reads of the inputs, want 1", n)
	}
}

// Inputs that differ in the audit policy alone have the same digest, but not
// the same plan: what the policy keeps out of the log stays.
func TestPlanFollowsTheAuditPolicy(t *testing.T) {
	s, _, _ := exceptionServer(t, auth.None{}, collected(t))
	var policies []rbac.AuditPolicy
	fetch := s.Fetch
	s.Fetch = func(ctx context.Context) (Inputs, error) {
		in, err := fetch(ctx)
		in.Window.AuditPolicies = policies
		return in, err
	}
	h := s.Handler()
	if got := plannedVerbs(t, h, ""); strings.Join(got, ",") != "get" {
		t.Fatalf("without a policy: verbs %v, want get", got)
	}
	send(h, "POST", "/api/v1/exceptions", deletePods)
	policies = []rbac.AuditPolicy{{Policy: `{"apiVersion":"audit.k8s.io/v1","kind":"Policy","rules":[{"level":"None","verbs":["delete"]},{"level":"Metadata"}]}`}}
	if _, err := s.read(); err != nil {
		t.Fatal(err)
	}
	send(h, "DELETE", "/api/v1/exceptions/"+listed(t, h)[0].ID, "")
	if got := plannedVerbs(t, h, ""); strings.Join(got, ",") != "delete,get" {
		t.Errorf("with a policy that drops deletes: verbs %v, want delete,get", got)
	}
}

// A plan is made once for all who ask for it, and is that of the identity
// and threshold asked for.
func TestPlansAreKeptApart(t *testing.T) {
	in := planInputs(t, t0.Add(72*time.Hour), use(excessSA, "get", "pods", "demo"))
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) { return in, nil })
	h := s.Handler()
	urls := []string{planURL(excessSA.String(), ""), planURL(excessSA.String(), "3d"), planURL(excessSA.String(), "7d"),
		planURL("User:"+excessSA.Username(), ""), planURL("User:demo/excess", ""), planURL("ServiceAccount:kube-system/coredns", "")}
	want := make([]string, len(urls))
	for i, u := range urls {
		alone, _ := newServer(auth.None{}, static(in))
		want[i] = get(alone.Handler(), u).Body.String()
	}
	var wg sync.WaitGroup
	for range 4 {
		for i, u := range urls {
			wg.Go(func() {
				if got := get(h, u).Body.String(); got != want[i] {
					t.Errorf("%s:\n%s\nwant\n%s", u, got, want[i])
				}
			})
		}
	}
	wg.Wait()
	refreshed(s, h, c, s.Refresh)
	for i, u := range urls {
		if got := get(h, u).Body.String(); got != want[i] {
			t.Errorf("after a refresh, %s:\n%s\nwant\n%s", u, got, want[i])
		}
	}
	if n := len(s.plans.made); n != len(urls) {
		t.Errorf("%d plans made for %d asked for, before and after a refresh that changed nothing", n, len(urls))
	}
}

// The plans kept take a bounded room, whoever asks for how many names.
func TestPlansAreBounded(t *testing.T) {
	var c plans
	big := plan{yaml: make([]byte, maxPlanBytes/3)}
	key := func(i int) planKey { return planKey{id: rbac.Subject{Kind: rbac.KindUser, Name: strconv.Itoa(i)}} }
	for i := range 20 {
		c.put(key(i), big)
		if _, ok := c.get(key(i)); !ok || len(c.made) > 3 || c.size > maxPlanBytes {
			t.Fatalf("after %d plans: the last one kept %t, %d kept of %d bytes", i+1, ok, len(c.made), c.size)
		}
	}
	c.put(key(20), plan{yaml: make([]byte, maxPlanBytes+1)})
	if c.size > maxPlanBytes {
		t.Errorf("a plan over the limit is kept: %d bytes", c.size)
	}
}

func TestPlanRefusals(t *testing.T) {
	end := t0.Add(72 * time.Hour)
	s, _ := newServer(auth.None{}, static(planInputs(t, end, use(excessSA, "get", "pods", "demo"))))
	h := s.Handler()
	for _, c := range []struct {
		target string
		code   int
		error  string
	}{
		{"/api/v1/plan", http.StatusBadRequest, "subject is required"},
		{planURL("", "7d"), http.StatusBadRequest, "subject is required"},
		{planURL("Group:system:masters", ""), http.StatusBadRequest, "a Group makes no requests of its own"},
		{planURL("ServiceAccount:demo", ""), http.StatusBadRequest, "ServiceAccount:<namespace>/<name>"},
		{planURL("Pod:demo/target", ""), http.StatusBadRequest, "is not ServiceAccount:<namespace>/<name> or User:<name>"},
		{planURL(excessSA.String(), "1d"), http.StatusBadRequest, "idle must be one of 3d, 7d, 30d"},
		{planURL("ServiceAccount:kube-system/coredns", ""), http.StatusUnprocessableEntity,
			"ServiceAccount:kube-system/coredns: no plan: a control-plane identity"},
		{planURL("User:nobody", ""), http.StatusUnprocessableEntity, "User:nobody: no plan: no binding names it"},
		// the page's threshold is longer than the 3 days of log: nothing reads unused, so there is no plan
		{planURL(excessSA.String(), "7d"), http.StatusUnprocessableEntity,
			"ServiceAccount:demo/excess: no plan: the audit log covers 3d, less than the 7d idle threshold"},
	} {
		w := get(h, c.target)
		var body struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != c.code ||
			w.Header().Get("Content-Type") != "application/json" || !strings.Contains(body.Error, c.error) {
			t.Errorf("%s: %d %q, want %d with %q", c.target, w.Code, w.Body, c.code, c.error)
		}
	}
}

// Before the collector has counted a request there is nothing to plan from;
// an input that cannot be read is answered as the view answers it.
func TestPlanBeforeAnythingIsCounted(t *testing.T) {
	for _, c := range []struct {
		window rbac.Window
		error  string
	}{
		{rbac.Window{Cluster: "kind"}, "no plan: no request has been recorded yet"},
		{rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 20, EventsUndecided: 20}), "no plan: none of the 20 events"},
	} {
		s, _ := newServer(auth.None{}, static(Inputs{Cluster: "kind", Window: c.window, At: t0}))
		w := get(s.Handler(), planURL(excessSA.String(), ""))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), c.error) {
			t.Errorf("%+v: %d %s", c.window, w.Code, w.Body)
		}
	}
	s, _ := newServer(auth.None{}, func(context.Context) (Inputs, error) { return Inputs{}, errors.New("boom") })
	if w := get(s.Handler(), planURL(excessSA.String(), "")); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "boom") {
		t.Errorf("failed read: %d %s", w.Code, w.Body)
	}
}

// The plan is a read: a read-only UI serves it, and it sits behind sign-in.
func TestPlanIsARead(t *testing.T) {
	in := planInputs(t, t0.Add(time.Hour), use(excessSA, "get", "pods", "demo"))
	s, _ := newServer(auth.None{}, static(in))
	s.ReadOnly = true
	if w := get(s.Handler(), planURL(excessSA.String(), "")); w.Code != http.StatusOK {
		t.Errorf("read-only: %d %s", w.Code, w.Body)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	basic, err := auth.NewBasic([]byte("alice:" + string(hash)))
	if err != nil {
		t.Fatal(err)
	}
	s, _ = newServer(basic, static(in))
	if w := get(s.Handler(), planURL(excessSA.String(), "")); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "kbg-") {
		t.Errorf("signed out: %d %s", w.Code, w.Body)
	}
}

// The panel offers the plan for a User or ServiceAccount, read-only too, and
// not for a group; its dialog says what the server's YAML does, from its
// comments, and a refusal says why.
func TestPanelOffersThePlan(t *testing.T) {
	in := planInputs(t, t0.Add(72*time.Hour), use(excessSA, "get", "pods", "demo"))
	snap, err := rbactest.ParseSnapshot([]byte(snapshotYAML + `- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: devs, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: excess}
  subjects: [{kind: Group, name: devs, apiGroup: rbac.authorization.k8s.io}]
`))
	if err != nil {
		t.Fatal(err)
	}
	in.Snapshot = snap
	s, _ := newServer(auth.None{}, static(in))
	w := get(s.Handler(), planURL(excessSA.String(), "3d"))
	if w.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", w.Code, w.Body)
	}
	panel, err := filepath.Abs("web/panel.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(panel))
	var got struct {
		Buttons  map[string]bool
		Subject  string
		Plan     string
		Refused  string
		ReadOnly bool
	}
	runModel(t, map[string]any{"view": in.View(3 * 24 * time.Hour), "yaml": w.Body.String()}, `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const P = await import(`+string(src)+`);
const text = h => h.replace(/<[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[e]);
const m = M.buildModel(view.view, '3d');
const drawn = (node, model) => { const panel = {}; P.drawPanel(panel, node, model); return panel.innerHTML.includes('data-plan'); };
const sa = m.byId.get('demo/excess');
out({
  Buttons: Object.fromEntries(m.nodes.map(n => [n.id, drawn(n, m)])),
  Subject: P.planSubject(sa),
  Plan: text(P.planHtml(sa, m, { yaml: view.yaml, file: 'kbg-sa-demo.excess.yaml', url: 'blob:x' })),
  Refused: text(P.planHtml(sa, m, { error: 'ServiceAccount:demo/excess: no plan: the audit log covers 3d, less than the 7d idle threshold.', status: 422 })),
  ReadOnly: drawn(sa, { ...m, readOnly: true }),
});`, &got)
	if !got.Buttons["demo/excess"] || got.Buttons["group/devs"] || !got.ReadOnly {
		t.Errorf("Generate roles offered on %v, read-only %t", got.Buttons, got.ReadOnly)
	}
	if got.Subject != "ServiceAccount:demo/excess" {
		t.Errorf("subject %q", got.Subject)
	}
	for _, want := range []string{"Least-privilege roles for demo/excess", "ServiceAccount · unused means idle 3 days",
		"Creates 1 role of its own, each with a binding, and takes it out of 1 binding.", "kind: \"Role\"", "Download kbg-sa-demo.excess.yaml"} {
		if !strings.Contains(got.Plan, want) {
			t.Errorf("plan dialog lacks %q:\n%s", want, got.Plan)
		}
	}
	if !strings.Contains(got.Refused, "No plan. The audit log covers 3d, less than the 7d idle threshold.") || strings.Contains(got.Refused, "Download") {
		t.Errorf("refusal dialog:\n%s", got.Refused)
	}
}

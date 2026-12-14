package ui

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newServer(mode auth.Mode, load func(context.Context, time.Duration) (View, error)) (*Server, *clock) {
	c := &clock{t: t0}
	return &Server{Auth: mode, Load: load, Refresh: 5 * time.Minute, Now: c.now, Logf: func(string, ...any) {}}, c
}

func get(h http.Handler, target string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Host = "localhost:8080"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func viewWith(eventsSeen int64) View {
	v := View{Workloads: []kube.Workload{}, GeneratedAt: t0}
	v.Report.Cluster = "kind"
	v.Report.Window.EventsSeen = eventsSeen
	return v
}

func static(v View) func(context.Context, time.Duration) (View, error) {
	return func(context.Context, time.Duration) (View, error) { return v, nil }
}

func TestHeadersOnEveryResponse(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	basic, err := auth.NewBasic([]byte("alice:" + string(hash)))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []auth.Mode{auth.None{}, basic} {
		s, _ := newServer(mode, static(viewWith(1)))
		h := s.Handler()
		for _, path := range []string{"/", "/index.html", "/app.js", "/style.css", "/missing.js", "/api/v1/view", "/api/v1/other", "/auth/login"} {
			w := get(h, path, "Authorization", "Basic "+basicCreds("alice", "pw"))
			hd := w.Header()
			if hd.Get("Content-Security-Policy") != "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'" ||
				hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("X-KRG-Auth") != mode.Name() {
				t.Errorf("%s %s (%d): headers %v", mode.Name(), path, w.Code, hd)
			}
			api := strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/auth/")
			if (hd.Get("Cache-Control") == "no-store") != api {
				t.Errorf("%s %s: Cache-Control %q", mode.Name(), path, hd.Get("Cache-Control"))
			}
		}
		// A refused request carries the headers too.
		w := get(h, "/api/v1/view")
		if mode == basic && (w.Code != http.StatusUnauthorized || w.Header().Get("Content-Security-Policy") == "" ||
			w.Header().Get("X-KRG-Auth") != "basic" || w.Header().Get("Cache-Control") != "no-store") {
			t.Errorf("401: %d %v", w.Code, w.Header())
		}
	}
}

func basicCreds(user, pw string) string {
	r, _ := http.NewRequest("GET", "/", nil)
	r.SetBasicAuth(user, pw)
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
}

func TestStaticFiles(t *testing.T) {
	s, _ := newServer(auth.None{}, static(viewWith(1)))
	h := s.Handler()
	for path, want := range map[string]string{
		"/":              "text/html; charset=utf-8",
		"/app.js":        "text/javascript; charset=utf-8",
		"/app.css":       "text/css; charset=utf-8",
		"/icons/k8s.svg": "image/svg+xml",
	} {
		w := get(h, path)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != want {
			t.Errorf("%s: %d %q, want %q", path, w.Code, w.Header().Get("Content-Type"), want)
		}
	}
	if w := get(h, "/missing.js"); w.Code != http.StatusNotFound {
		t.Errorf("missing file: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/api/v1/view", nil)
	r.Host = "localhost"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestViewGzip(t *testing.T) {
	s, _ := newServer(auth.None{}, static(viewWith(3)))
	h := s.Handler()
	decode := func(r io.Reader) View {
		var v View
		if err := json.NewDecoder(r).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	w := get(h, "/api/v1/view", "Accept-Encoding", "br, gzip")
	if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("gzip: %d %v", w.Code, w.Header())
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	if v := decode(zr); v.Report.Window.EventsSeen != 3 {
		t.Errorf("gzip view %+v", v)
	}
	for _, ae := range []string{"", "identity", "gzip;q=0", "deflate"} {
		w := get(h, "/api/v1/view", "Accept-Encoding", ae)
		if w.Header().Get("Content-Encoding") != "" {
			t.Errorf("Accept-Encoding %q got gzip", ae)
		}
		if v := decode(w.Body); v.Report.Window.EventsSeen != 3 {
			t.Errorf("plain view %+v", v)
		}
	}
	// The contract's field names.
	var raw map[string]json.RawMessage
	json.Unmarshal(get(h, "/api/v1/view").Body.Bytes(), &raw)
	if len(raw) != 3 || raw["report"] == nil || string(raw["workloads"]) != "[]" || raw["generatedAt"] == nil {
		t.Errorf("view fields %v", raw)
	}
}

// Concurrent requests share one computation, and the result is reused until
// the refresh interval passes.
func TestViewIsComputedOncePerRefresh(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	s, c := newServer(auth.None{}, func(context.Context, time.Duration) (View, error) {
		calls.Add(1)
		<-release
		return viewWith(1), nil
	})
	h := s.Handler()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if w := get(h, "/api/v1/view"); w.Code != http.StatusOK {
				t.Errorf("concurrent request: %d", w.Code)
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d computations for 10 concurrent requests", n)
	}
	c.add(5*time.Minute - time.Second)
	get(h, "/api/v1/view")
	if n := calls.Load(); n != 1 {
		t.Fatalf("recomputed before the refresh interval: %d", n)
	}
	c.add(time.Second)
	get(h, "/api/v1/view")
	if n := calls.Load(); n != 2 {
		t.Fatalf("not recomputed after the refresh interval: %d", n)
	}
}

// A client that gives up does not cancel the computation others wait for.
func TestViewSurvivesACanceledRequest(t *testing.T) {
	release := make(chan struct{})
	var sawCancel atomic.Bool
	s, _ := newServer(auth.None{}, func(ctx context.Context, _ time.Duration) (View, error) {
		<-release
		sawCancel.Store(ctx.Err() != nil)
		return viewWith(1), nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := s.view(ctx, ""); done <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request: %v", err)
	}
	close(release)
	if body, err := s.view(context.Background(), ""); err != nil || body == nil {
		t.Fatalf("view after a canceled request: %v", err)
	}
	if sawCancel.Load() {
		t.Error("the computation saw the request's cancellation")
	}
}

// Waiting for the collector or after a failure, the view is rebuilt within
// seconds; a failure after a good view keeps serving the good one.
func TestViewRetriesSoonWhenEmptyOrFailing(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	events := atomic.Int64{}
	s, c := newServer(auth.None{}, func(context.Context, time.Duration) (View, error) {
		calls.Add(1)
		if fail.Load() {
			return View{}, errors.New("snapshot: forbidden")
		}
		return viewWith(events.Load()), nil
	})
	h := s.Handler()
	eventsSeen := func() int64 {
		w := get(h, "/api/v1/view")
		var v View
		json.Unmarshal(w.Body.Bytes(), &v)
		return v.Report.Window.EventsSeen
	}
	if eventsSeen() != 0 {
		t.Fatal("not empty")
	}
	events.Store(5)
	c.add(retry)
	if got := eventsSeen(); got != 5 {
		t.Fatalf("empty view not rebuilt after %v: %d events", retry, got)
	}

	fail.Store(true)
	c.add(5 * time.Minute)
	if got := eventsSeen(); got != 5 {
		t.Fatalf("a failure dropped the last good view: %d", got)
	}
	n := calls.Load()
	c.add(retry - time.Second)
	eventsSeen()
	if calls.Load() != n {
		t.Fatal("a failure was retried at once")
	}

	// Without a good view the error is answered, and cached for retry.
	s2, c2 := newServer(auth.None{}, func(context.Context, time.Duration) (View, error) { calls.Add(1); return View{}, errors.New("boom") })
	h2 := s2.Handler()
	w := get(h2, "/api/v1/view")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "boom") || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("error: %d %s", w.Code, w.Body)
	}
	n = calls.Load()
	get(h2, "/api/v1/view")
	c2.add(retry)
	get(h2, "/api/v1/view")
	if got := calls.Load() - n; got != 1 {
		t.Fatalf("%d retries within and after %v, want 1", got, retry)
	}
}

const snapshotYAML = `
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: excess, namespace: demo}
  rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, delete]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: excess, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: excess}
  subjects: [{kind: ServiceAccount, name: excess, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: dns}
  rules:
  - {apiGroups: [""], resources: [services], verbs: [list]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: dns}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: dns}
  subjects: [{kind: ServiceAccount, name: coredns, namespace: kube-system}]
`

func loader(t *testing.T, db string) *Loader {
	t.Helper()
	snap, err := kube.ParseSnapshot([]byte(snapshotYAML))
	if err != nil {
		t.Fatal(err)
	}
	return &Loader{
		DB: db, Cluster: "kind",
		Snapshot: func(context.Context) (rbac.Snapshot, error) { return snap, nil },
		Workloads: func(context.Context) ([]kube.Workload, error) {
			return []kube.Workload{{Namespace: "demo", Kind: "Pod", Name: "target", ServiceAccount: "excess", Pods: []string{"target"}}}, nil
		},
		Now:  func() time.Time { return t0 },
		Logf: t.Logf,
	}
}

func use(sub rbac.Subject, verb, resource, ns string) rbac.Usage {
	return rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind", Subject: sub, Verb: verb, Resource: resource, Namespace: ns},
		Count: 2, FirstSeen: t0, LastSeen: t0}
}

func TestLoaderEmptyStates(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	check := func(name string, v View, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Report.Window.EventsSeen != 0 || len(v.Report.Subjects) != 0 || v.Workloads == nil || len(v.Workloads) != 0 ||
			v.Report.Cluster != "kind" || !v.GeneratedAt.Equal(t0) {
			t.Fatalf("%s: %+v", name, v)
		}
	}
	missing := filepath.Join(dir, "missing.db")
	v, err := loader(t, missing).Load(ctx, 0)
	check("missing database", v, err)

	bare := filepath.Join(dir, "bare.db")
	if err := os.WriteFile(bare, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	v, err = loader(t, bare).Load(ctx, 0)
	check("database created but without its schema yet", v, err)

	path := filepath.Join(dir, "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	v, err = loader(t, path).Load(ctx, 0)
	check("database without events", v, err)
}

func TestLoaderBuildsTheView(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	coredns := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "kube-system", Name: "coredns"}
	if err := st.Flush(ctx, []rbac.Usage{use(excess, "get", "pods", "demo"), use(coredns, "list", "services", "")},
		rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 4, EventsCounted: 4}, rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	l := loader(t, path)
	v, err := l.Load(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	system := map[string]bool{}
	for _, s := range v.Report.Subjects {
		system[s.Subject.String()] = s.System
	}
	if len(system) != 2 || system[excess.String()] || !system[coredns.String()] {
		t.Fatalf("subjects and system flags: %v", system)
	}
	if len(v.Workloads) != 1 || v.Workloads[0].ServiceAccount != "excess" {
		t.Fatalf("workloads %+v", v.Workloads)
	}
	perms := map[string]rbac.Verdict{}
	for _, s := range v.Report.Subjects {
		if s.Subject == excess {
			for _, p := range s.Bindings[0].Rules[0].Permissions {
				perms[p.Verb] = p.Verdict
			}
		}
	}
	if perms["get"] != rbac.Used || perms["list"] != rbac.Unused || perms["delete"] != rbac.Unused {
		t.Fatalf("demo/excess permissions %v", perms)
	}

	// Without workloads the view still loads.
	l.Workloads = func(context.Context) ([]kube.Workload, error) { return nil, errors.New("pods is forbidden") }
	if v, err := l.Load(ctx, 0); err != nil || v.Workloads == nil || len(v.Workloads) != 0 || len(v.Report.Subjects) != 2 {
		t.Fatalf("view without workloads: %v %+v", err, v.Workloads)
	}
	l.Snapshot = func(context.Context) (rbac.Snapshot, error) { return rbac.Snapshot{}, errors.New("forbidden") }
	if _, err := l.Load(ctx, 0); err == nil {
		t.Fatal("a failed snapshot gave a view")
	}
}

// With an idle threshold a permission counts as used only if it was used
// within the threshold before the window's end; verdicts, suggestions,
// removable bindings and the confidence text all follow.
func TestLoaderIdleThreshold(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	end := t0.Add(48 * time.Hour)
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	coredns := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "kube-system", Name: "coredns"}
	at := func(u rbac.Usage, last time.Time) rbac.Usage { u.LastSeen = last; return u }
	if err := st.Flush(ctx, []rbac.Usage{
		at(use(excess, "get", "pods", "demo"), t0.Add(10*time.Hour)),
		at(use(excess, "list", "pods", "demo"), end.Add(-time.Hour)),
		at(use(coredns, "list", "services", ""), t0.Add(time.Hour)),
	}, rbac.Window{Cluster: "kind", Start: t0, End: end, EventsSeen: 6, EventsCounted: 6}, rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		verbs     map[string]rbac.Verdict
		narrowed  []string
		removable []string
		window    rbac.Window
		caveat    string
	}
	load := func(idle time.Duration) outcome {
		t.Helper()
		v, err := loader(t, path).Load(ctx, idle)
		if err != nil {
			t.Fatal(err)
		}
		o := outcome{verbs: map[string]rbac.Verdict{}, window: v.Report.Window, caveat: v.Report.Confidence[0]}
		for _, s := range v.Report.Subjects {
			if s.Subject != excess {
				continue
			}
			rule := s.Bindings[0].Rules[0]
			for _, p := range rule.Permissions {
				o.verbs[p.Verb] = p.Verdict
			}
			if sg := rule.Suggestion; sg != nil && sg.Action == rbac.NarrowRule {
				for _, r := range sg.Rules {
					o.narrowed = append(o.narrowed, r.Verbs...)
				}
			}
		}
		for _, rm := range v.Report.RemovableBindings {
			o.removable = append(o.removable, rm.Binding.Name)
		}
		return o
	}

	whole := load(0)
	if whole.verbs["get"] != rbac.Used || whole.verbs["list"] != rbac.Used || whole.verbs["delete"] != rbac.Unused {
		t.Fatalf("whole window: %v", whole.verbs)
	}
	if strings.Join(whole.narrowed, ",") != "get,list" || len(whole.removable) != 0 {
		t.Fatalf("whole window: narrowed to %v, removable %v", whole.narrowed, whole.removable)
	}
	if !whole.window.Start.Equal(t0) || !whole.window.ObservedFrom.IsZero() || strings.Contains(whole.caveat, "idle") {
		t.Fatalf("whole window: %+v %q", whole.window, whole.caveat)
	}

	day := load(24 * time.Hour)
	if day.verbs["get"] != rbac.Unused || day.verbs["list"] != rbac.Used || day.verbs["delete"] != rbac.Unused {
		t.Fatalf("24h: %v", day.verbs)
	}
	if strings.Join(day.narrowed, ",") != "list" || strings.Join(day.removable, ",") != "dns" {
		t.Fatalf("24h: narrowed to %v, removable %v", day.narrowed, day.removable)
	}
	if !day.window.Start.Equal(end.Add(-24*time.Hour)) || !day.window.End.Equal(end) || !day.window.ObservedFrom.Equal(t0) ||
		!strings.Contains(day.caveat, "used in the last 24h before the window's end") {
		t.Fatalf("24h: %+v %q", day.window, day.caveat)
	}

	// A threshold longer than the window changes nothing.
	if month := load(30 * 24 * time.Hour); !month.window.Start.Equal(t0) || month.verbs["get"] != rbac.Used {
		t.Fatalf("30d over a 48h window: %+v %v", month.window, month.verbs)
	}
}

// Each idle preset is cached on its own, built only when asked for, and every
// cached view goes stale at the same refresh. Anything else is refused.
func TestViewPerIdlePreset(t *testing.T) {
	var mu sync.Mutex
	var loads []time.Duration
	s, c := newServer(auth.None{}, func(_ context.Context, idle time.Duration) (View, error) {
		mu.Lock()
		loads = append(loads, idle)
		mu.Unlock()
		v := viewWith(1)
		v.Report.Cluster = idle.String()
		return v, nil
	})
	h := s.Handler()
	cluster := func(target string) string {
		t.Helper()
		w := get(h, target)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body)
		}
		var v View
		json.Unmarshal(w.Body.Bytes(), &v)
		return v.Report.Cluster
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(loads) }

	for _, bad := range []string{"2h", "24", "1d", "0", "-1h", "whole"} {
		w := get(h, "/api/v1/view?idle="+bad)
		if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/json" ||
			!strings.Contains(w.Body.String(), "1h, 6h, 24h, 7d, 30d") {
			t.Errorf("idle=%s: %d %s", bad, w.Code, w.Body)
		}
	}
	if n := count(); n != 0 {
		t.Fatalf("refused presets loaded %d views", n)
	}

	if got := cluster("/api/v1/view?idle=24h"); got != "24h0m0s" {
		t.Fatalf("idle=24h served %q", got)
	}
	if got := cluster("/api/v1/view?idle=7d"); got != "168h0m0s" {
		t.Fatalf("idle=7d served %q", got)
	}
	if got := cluster("/api/v1/view"); got != "0s" {
		t.Fatalf("whole window served %q", got)
	}
	if got := cluster("/api/v1/view?idle="); got != "0s" {
		t.Fatalf("empty idle served %q", got)
	}
	cluster("/api/v1/view?idle=24h")
	if n := count(); n != 3 {
		t.Fatalf("%d loads for three presets asked twice: %v", n, loads)
	}

	// A preset first asked for late in a refresh period is rebuilt with the others.
	c.add(4 * time.Minute)
	cluster("/api/v1/view?idle=1h")
	c.add(time.Minute)
	for _, q := range []string{"", "?idle=1h", "?idle=24h", "?idle=7d", "", "?idle=1h"} {
		cluster("/api/v1/view" + q)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 0, time.Hour, 0, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}; !slices.Equal(loads, want) {
		t.Fatalf("loads %v, want %v", loads, want)
	}
}

func TestHealth(t *testing.T) {
	w := get(Health(), "/healthz")
	if w.Code != http.StatusOK {
		t.Fatalf("healthz: %d", w.Code)
	}
}

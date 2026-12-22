package ui

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

func newServer(mode auth.Mode, fetch func(context.Context) (Inputs, error)) (*Server, *clock) {
	c := &clock{t: t0}
	return &Server{Config: Config{Auth: mode, Refresh: 5 * time.Minute, Now: c.now, Logf: func(string, ...any) {}}, Cluster: "kind", Fetch: fetch}, c
}

// refreshed moves the clock on by d and waits for the read that the next
// request starts: once a view is cached, a request after its refresh is
// due is answered from the cache while the read runs in the background.
func refreshed(s *Server, h http.Handler, c *clock, d time.Duration) {
	c.add(d)
	get(h, "/api/v1/view")
	s.bg.Wait()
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

// inputsWith are inputs of an hour's window without grants, collected with
// object names recorded, in which every event counted.
func inputsWith(eventsSeen int64) Inputs {
	return Inputs{Cluster: "kind", Workloads: []kube.Workload{}, At: t0,
		Window: rbac.Window{Cluster: "kind", Start: t0.Add(-time.Hour), End: t0, EventsSeen: eventsSeen, EventsCounted: eventsSeen,
			NamedResources: []rbac.NamedResource{{Resource: "secrets"}}}}
}

func static(in Inputs) func(context.Context) (Inputs, error) {
	return func(context.Context) (Inputs, error) { return in, nil }
}

func TestHeadersOnEveryResponse(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	basic, err := auth.NewBasic([]byte("alice:" + string(hash)))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []auth.Mode{auth.None{}, basic} {
		s, _ := newServer(mode, static(inputsWith(1)))
		h := s.Handler()
		for _, path := range []string{"/", "/index.html", "/app.js", "/style.css", "/missing.js", "/api/v1/view", "/api/v1/plan", "/api/v1/other", "/auth/login"} {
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
	s, _ := newServer(auth.None{}, static(inputsWith(1)))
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
	s, _ := newServer(auth.None{}, static(inputsWith(3)))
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
	if err := json.Unmarshal(get(h, "/api/v1/view").Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 8 || string(raw["defaultIdle"]) != `""` || raw["report"] == nil || string(raw["workloads"]) != "[]" || raw["generatedAt"] == nil ||
		string(raw["workloadsRead"]) != "false" || string(raw["coverage"]) != `{"covered":3600,"unread":0,"quiet":0}` ||
		string(raw["idlePresets"]) != `[{"name":"3d","seconds":259200},{"name":"7d","seconds":604800},{"name":"30d","seconds":2592000}]` ||
		string(raw["exceptionDurations"]) != `[{"name":"7d","seconds":604800},{"name":"30d","seconds":2592000},{"name":"never","seconds":0}]` {
		t.Errorf("view fields %s", get(h, "/api/v1/view").Body)
	}
}

// A poll that already holds the view gets 304 and no body until the view
// changes. Each encoding has its own tag.
func TestViewNotModified(t *testing.T) {
	var events atomic.Int64
	events.Store(3)
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) { return inputsWith(events.Load()), nil })
	h := s.Handler()
	first := get(h, "/api/v1/view", "Accept-Encoding", "gzip")
	tag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || !strings.HasPrefix(tag, `"`) {
		t.Fatalf("first: %d, ETag %q", first.Code, tag)
	}
	for _, inm := range []string{tag, "W/" + tag, `"other", ` + tag, "*"} {
		w := get(h, "/api/v1/view", "Accept-Encoding", "gzip", "If-None-Match", inm)
		if w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("ETag") != tag || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("If-None-Match %s: %d, %d bytes, %v", inm, w.Code, w.Body.Len(), w.Header())
		}
	}
	plain := get(h, "/api/v1/view", "If-None-Match", tag)
	if plain.Code != http.StatusOK || plain.Header().Get("ETag") == tag || plain.Header().Get("Content-Encoding") != "" {
		t.Fatalf("without gzip, the gzip tag matched: %d %v", plain.Code, plain.Header())
	}
	if w := get(h, "/api/v1/view", "If-None-Match", plain.Header().Get("ETag")); w.Code != http.StatusNotModified {
		t.Errorf("plain tag: %d", w.Code)
	}

	events.Store(4)
	refreshed(s, h, c, 5*time.Minute)
	w := get(h, "/api/v1/view", "Accept-Encoding", "gzip", "If-None-Match", tag)
	if w.Code != http.StatusOK || w.Header().Get("ETag") == tag || w.Body.Len() == 0 {
		t.Fatalf("a changed view: %d %v", w.Code, w.Header())
	}
}

// The front end is gzipped once, served gzipped to clients that accept it,
// revalidated on every load and answered 304 while unchanged.
func TestStaticFilesGzipAndRevalidate(t *testing.T) {
	s, _ := newServer(auth.None{}, static(inputsWith(1)))
	h := s.Handler()
	want, err := web.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	gz := get(h, "/app.js", "Accept-Encoding", "gzip")
	hd := gz.Header()
	if gz.Code != http.StatusOK || hd.Get("Content-Encoding") != "gzip" || hd.Get("Cache-Control") != "no-cache" ||
		hd.Get("Vary") != "Accept-Encoding" || hd.Get("ETag") == "" || hd.Get("Content-Length") != strconv.Itoa(gz.Body.Len()) {
		t.Fatalf("gzip: %d %v", gz.Code, hd)
	}
	if gz.Body.Len() >= len(want)/2 {
		t.Errorf("app.js gzipped to %d of %d bytes", gz.Body.Len(), len(want))
	}
	zr, err := gzip.NewReader(gz.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); !bytes.Equal(got, want) {
		t.Fatal("gzipped app.js differs from the embedded file")
	}
	if w := get(h, "/app.js", "Accept-Encoding", "gzip", "If-None-Match", hd.Get("ETag")); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("revalidate: %d, %d bytes", w.Code, w.Body.Len())
	}
	plain := get(h, "/app.js")
	if plain.Code != http.StatusOK || !bytes.Equal(plain.Body.Bytes(), want) || plain.Header().Get("ETag") == hd.Get("ETag") {
		t.Fatalf("plain: %d %v", plain.Code, plain.Header())
	}
	if get(h, "/").Body.String() != get(h, "/index.html").Body.String() {
		t.Error("/ is not index.html")
	}
	if w := get(h, "/icons/"); w.Code != http.StatusNotFound {
		t.Errorf("a directory: %d", w.Code)
	}
}

// Concurrent requests share one read, and it is reused until the refresh
// interval passes. Then the next request starts one read in the background.
func TestViewIsComputedOncePerRefresh(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) {
		calls.Add(1)
		<-release
		return inputsWith(1), nil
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
	refreshed(s, h, c, time.Second)
	if n := calls.Load(); n != 2 {
		t.Fatalf("not recomputed after the refresh interval: %d", n)
	}
}

// A client that gives up does not cancel the computation others wait for.
func TestViewSurvivesACanceledRequest(t *testing.T) {
	release := make(chan struct{})
	var sawCancel atomic.Bool
	s, _ := newServer(auth.None{}, func(ctx context.Context) (Inputs, error) {
		<-release
		sawCancel.Store(ctx.Err() != nil)
		return inputsWith(1), nil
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
	if b, err := s.view(context.Background(), ""); err != nil || b.gz == nil {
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
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) {
		calls.Add(1)
		if fail.Load() {
			return Inputs{}, errors.New("snapshot: forbidden")
		}
		return inputsWith(events.Load()), nil
	})
	h := s.Handler()
	eventsSeen := func() int64 {
		w := get(h, "/api/v1/view")
		var v View
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v.Report.Window.EventsSeen
	}
	if eventsSeen() != 0 {
		t.Fatal("not empty")
	}
	events.Store(5)
	refreshed(s, h, c, retry)
	if got := eventsSeen(); got != 5 {
		t.Fatalf("empty view not rebuilt after %v: %d events", retry, got)
	}

	fail.Store(true)
	refreshed(s, h, c, 5*time.Minute)
	if got := eventsSeen(); got != 5 {
		t.Fatalf("a failure dropped the last good view: %d", got)
	}
	n := calls.Load()
	c.add(retry - time.Second)
	eventsSeen()
	s.bg.Wait()
	if calls.Load() != n {
		t.Fatal("a failure was retried at once")
	}
	refreshed(s, h, c, time.Second)
	if calls.Load() != n+1 {
		t.Fatalf("a failure was not retried after %v", retry)
	}

	// Without a good view the error is answered, and cached for retry.
	s2, c2 := newServer(auth.None{}, func(context.Context) (Inputs, error) { calls.Add(1); return Inputs{}, errors.New("boom") })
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

// load reads the inputs and derives one view, as the server does.
func load(l *Loader, idle time.Duration) (View, error) {
	in, err := l.Fetch(context.Background())
	if err != nil {
		return View{}, err
	}
	return in.View(idle), nil
}

func use(sub rbac.Subject, verb, resource, ns string) rbac.Usage {
	return rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind", Subject: sub, Verb: verb, Resource: resource, Namespace: ns},
		Count: 2, FirstSeen: t0, LastSeen: t0}
}

func TestLoaderEmptyStates(t *testing.T) {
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
	v, err := load(loader(t, missing), 0)
	check("missing database", v, err)

	bare := filepath.Join(dir, "bare.db")
	if err := os.WriteFile(bare, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	v, err = load(loader(t, bare), 0)
	check("database created but without its schema yet", v, err)

	path := filepath.Join(dir, "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	v, err = load(loader(t, path), 0)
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
	v, err := load(l, 0)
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
	if v, err := load(l, 0); err != nil || v.Workloads == nil || len(v.Workloads) != 0 || len(v.Report.Subjects) != 2 {
		t.Fatalf("view without workloads: %v %+v", err, v.Workloads)
	}
	l.Snapshot = func(context.Context) (rbac.Snapshot, error) { return rbac.Snapshot{}, errors.New("forbidden") }
	if _, err := load(l, 0); err == nil {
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
	with := func(idle time.Duration) outcome {
		t.Helper()
		v, err := load(loader(t, path), idle)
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

	whole := with(0)
	if whole.verbs["get"] != rbac.Used || whole.verbs["list"] != rbac.Used || whole.verbs["delete"] != rbac.Unused {
		t.Fatalf("whole window: %v", whole.verbs)
	}
	if strings.Join(whole.narrowed, ",") != "get,list" || len(whole.removable) != 0 {
		t.Fatalf("whole window: narrowed to %v, removable %v", whole.narrowed, whole.removable)
	}
	if !whole.window.Start.Equal(t0) || !whole.window.ObservedFrom.IsZero() || strings.Contains(whole.caveat, "idle") {
		t.Fatalf("whole window: %+v %q", whole.window, whole.caveat)
	}

	day := with(24 * time.Hour)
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
	if month := with(30 * 24 * time.Hour); !month.window.Start.Equal(t0) || month.verbs["get"] != rbac.Used {
		t.Fatalf("30d over a 48h window: %+v %v", month.window, month.verbs)
	}
}

// "Idle for 3d" means three days of log: the idle window walks back over
// the time the log covered, past a stretch it was not read or held nothing.
func TestIdleWindowWalksBackOverCoveredTime(t *testing.T) {
	end := t0.Add(10 * 24 * time.Hour)
	before := func(h int) time.Time { return end.Add(-time.Duration(h) * time.Hour) }
	sub := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "a"}
	at := func(verb string, last time.Time) rbac.Usage {
		u := use(sub, verb, "pods", "demo")
		u.LastSeen = last
		return u
	}
	for _, gap := range []rbac.Gap{
		{From: before(50), To: before(31), Quiet: true, Msg: "nothing was written"},
		{From: before(50), To: before(31), Msg: "audit.log was replaced"},
	} {
		w := rbac.Window{Cluster: "kind", Start: t0, End: end, Gaps: []rbac.Gap{gap}}
		kept, older, got := recent([]rbac.Usage{at("get", before(80)), at("list", before(95))}, w, 72*time.Hour)
		if !got.Start.Equal(before(91)) || !got.ObservedFrom.Equal(t0) || !got.End.Equal(end) {
			t.Errorf("quiet %t: idle window %s to %s (observed from %s), want 3d19h before the end", gap.Quiet, got.Start, got.End, got.ObservedFrom)
		}
		if len(kept) != 1 || kept[0].Verb != "get" || len(older) != 1 || older[0].Verb != "list" {
			t.Errorf("quiet %t: kept %+v, older %+v", gap.Quiet, kept, older)
		}
	}
}

// Every idle preset is derived from one read of the inputs, each only when
// first asked for, and they all go stale together at the refresh. Anything
// else is refused.
func TestPresetsShareOneRead(t *testing.T) {
	var fetches atomic.Int32
	in := inputsWith(1)
	in.Window.Start = in.Window.End.Add(-10 * 24 * time.Hour)
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) { fetches.Add(1); return in, nil })
	h := s.Handler()
	start := func(target string) time.Duration {
		t.Helper()
		w := get(h, target)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body)
		}
		var v View
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v.Report.Window.End.Sub(v.Report.Window.Start)
	}

	for _, bad := range []string{"1h", "24h", "1d", "3", "0", "-1h", "whole", "all"} {
		w := get(h, "/api/v1/view?idle="+bad)
		if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/json" ||
			!strings.Contains(w.Body.String(), "3d, 7d, 30d") {
			t.Errorf("idle=%s: %d %s", bad, w.Code, w.Body)
		}
	}
	if n := fetches.Load(); n != 0 {
		t.Fatalf("refused presets read the inputs %d times", n)
	}

	for q, want := range map[string]time.Duration{"": 10 * 24 * time.Hour, "?idle=": 10 * 24 * time.Hour, "?idle=3d": 3 * 24 * time.Hour,
		"?idle=7d": 7 * 24 * time.Hour, "?idle=30d": 10 * 24 * time.Hour} {
		if got := start("/api/v1/view" + q); got != want {
			t.Errorf("%q: a window of %v, want %v", q, got, want)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Fatalf("%d reads for four presets", n)
	}
	c.add(4 * time.Minute)
	start("/api/v1/view?idle=3d")
	c.add(time.Minute)
	start("/api/v1/view?idle=3d")
	s.bg.Wait()
	start("/api/v1/view?idle=7d")
	if n := fetches.Load(); n != 2 {
		t.Fatalf("%d reads after one refresh, want 2", n)
	}
}

func TestHealth(t *testing.T) {
	w := get(Health(), "/healthz")
	if w.Code != http.StatusOK {
		t.Fatalf("healthz: %d", w.Code)
	}
}

// The confidence lines that say activity is missing are listed apart, so
// the page can put them in front.
func TestViewListsDataLoss(t *testing.T) {
	in := inputsWith(2)
	if v := in.View(0); len(v.DataLoss) != 0 || len(v.Report.Confidence) != 3 {
		t.Fatalf("a full window: data loss %q", v.DataLoss)
	}
	// A gap older than the idle threshold no longer touches what is analysed.
	in.Window.Start = t0.Add(-48 * time.Hour)
	in.Window.Gaps = []rbac.Gap{
		{From: t0.Add(-30 * time.Hour), To: t0.Add(-29 * time.Hour), Msg: "audit.log was replaced"},
		{From: t0.Add(-30 * time.Minute), To: t0.Add(-20 * time.Minute), Msg: "audit.log offset 10 to 20"},
	}
	in.Window.WebhookBatches.Throttled = 4
	in.Window.NamedResources = nil
	v := in.View(time.Hour)
	if len(v.DataLoss) != 3 || !strings.HasPrefix(v.DataLoss[0], "Object names were not recorded") ||
		!strings.Contains(v.DataLoss[1], "1 part of the log") || !strings.Contains(v.DataLoss[1], "audit.log offset 10 to 20") ||
		!strings.HasPrefix(v.DataLoss[2], "4 webhook deliveries") {
		t.Fatalf("data loss %q", v.DataLoss)
	}
	if !slices.Equal(v.Report.Confidence[3:], v.DataLoss) {
		t.Errorf("the confidence lines do not end with the data loss: %q", v.Report.Confidence)
	}
}

// The page's removal advice and narrowed copies need, in the view, the
// bindings a subject alone can leave, and for a rule an aggregated
// ClusterRole copies, the child role to edit.
func TestViewCarriesRemovalsAndEditTargets(t *testing.T) {
	snap, err := kube.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: agg}
  aggregationRule: {clusterRoleSelectors: [{matchLabels: {agg: "true"}}]}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: child, labels: {agg: "true"}}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: both, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agg}
  subjects: [{kind: ServiceAccount, name: user, namespace: demo}, {kind: ServiceAccount, name: idle, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	user := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "user"}
	in := inputsWith(2)
	in.Snapshot, in.Usage = snap, []rbac.Usage{use(user, "get", "pods", "demo")}
	body, err := json.Marshal(in.View(0))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Report struct {
			RemovableBindings []struct {
				Binding      rbac.ObjectRef
				WholeBinding bool
				Subjects     []rbac.Subject
			}
			Subjects []struct {
				Subject  rbac.Subject
				Bindings []struct {
					Rules []struct {
						AggregatedFrom []rbac.RuleRef
						Suggestion     struct{ Targets []rbac.RuleRef }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	rm := v.Report.RemovableBindings
	if len(rm) != 1 || rm[0].Binding.Name != "both" || rm[0].WholeBinding || len(rm[0].Subjects) != 1 || rm[0].Subjects[0].Name != "idle" {
		t.Errorf("removable bindings %+v, want idle to leave both", rm)
	}
	for _, s := range v.Report.Subjects {
		r := s.Bindings[0].Rules[0]
		if len(r.AggregatedFrom) != 1 || len(r.Suggestion.Targets) != 1 || r.Suggestion.Targets[0].Role.Name != "child" {
			t.Errorf("%s: aggregatedFrom %+v, targets %+v, want the child", s.Subject, r.AggregatedFrom, r.Suggestion.Targets)
		}
	}
}

// serve with a --cluster the database has no events for names the clusters
// it does hold, in the view for the page and once in the log.
func TestLoaderNamesOtherClusters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	for _, cluster := range []string{"prod", "dev"} {
		u := use(excess, "get", "pods", "demo")
		u.Cluster = cluster
		if err := st.Flush(context.Background(), []rbac.Usage{u},
			rbac.Window{Cluster: cluster, Start: t0, End: t0.Add(time.Hour), EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	l := loader(t, path)
	var logged []string
	l.Logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	for range 2 {
		v, err := load(l, 0)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(v.OtherClusters, ",") != "dev,prod" || len(v.Report.Subjects) != 0 {
			t.Fatalf("other clusters %q, subjects %d", v.OtherClusters, len(v.Report.Subjects))
		}
	}
	if len(logged) != 1 || !strings.Contains(logged[0], `no events for cluster "kind"`) || !strings.Contains(logged[0], "dev, prod") {
		t.Errorf("logged %q, want one line naming dev, prod", logged)
	}
	l.Cluster = "dev"
	if v, err := load(l, 0); err != nil || v.OtherClusters != nil || len(v.Report.Subjects) == 0 {
		t.Errorf("served cluster with events: other clusters %q, subjects %d, %v", v.OtherClusters, len(v.Report.Subjects), err)
	}
}

// The page opens on a week once the log covers one, stretches without a log
// aside, and on the whole window before.
func TestDefaultIdle(t *testing.T) {
	day := 24 * time.Hour
	w := rbac.Window{Start: t0.Add(-7 * day), End: t0}
	short, lost := w, w
	short.Start = short.Start.Add(time.Second)
	lost.Gaps = []rbac.Gap{{From: t0.Add(-2 * day), To: t0.Add(-day), Msg: "lost"}}
	for _, c := range []struct {
		w    rbac.Window
		want string
	}{{w, "7d"}, {short, ""}, {lost, ""}, {rbac.Window{}, ""}} {
		if got := defaultIdle(c.w); got != c.want {
			t.Errorf("%s to %s: %q, want %q", c.w.Start, c.w.End, got, c.want)
		}
	}
}

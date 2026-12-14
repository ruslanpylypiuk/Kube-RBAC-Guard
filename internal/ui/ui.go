// Package ui serves the web UI: the embedded front end, GET /api/v1/view
// and the exceptions API, behind one of the auth modes. Exceptions are the
// only thing it writes.
package ui

import (
	"bytes"
	"compress/gzip"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// web holds the front end. It is self-contained: replacing the directory
// replaces the UI. Files whose names start with "." or "_" are not embedded.
//
//go:embed web
var web embed.FS

// View is the body of GET /api/v1/view. Until the collector has recorded an
// event, Report is empty with Report.Window.EventsSeen 0.
type View struct {
	Report      report.Report   `json:"report"`
	Workloads   []kube.Workload `json:"workloads"`
	GeneratedAt time.Time       `json:"generatedAt"`
}

// Loader builds a View from the store, the RBAC snapshot and the workloads.
type Loader struct {
	DB, Cluster string
	Snapshot    func(ctx context.Context) (rbac.Snapshot, error)
	// Workloads may be nil (no API access); the view then has none.
	Workloads func(ctx context.Context) ([]kube.Workload, error)
	Now       func() time.Time
	Logf      func(format string, args ...any)
}

// Load builds the view. With idle > 0 a permission counts as used only if it
// was used within idle before the window's end.
func (l *Loader) Load(ctx context.Context, idle time.Duration) (View, error) {
	now := l.Now().UTC()
	empty := View{Report: report.Build(analyze.Result{Window: rbac.Window{Cluster: l.Cluster}}, now),
		Workloads: []kube.Workload{}, GeneratedAt: now}
	usage, window, exceptions, err := readStore(ctx, l.DB, l.Cluster)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return View{}, err
	}
	if window.EventsSeen == 0 {
		return empty, nil
	}
	snap, err := l.Snapshot(ctx)
	if err != nil {
		return View{}, fmt.Errorf("read RBAC snapshot: %w", err)
	}
	workloads := []kube.Workload{}
	if l.Workloads != nil {
		if w, err := l.Workloads(ctx); err != nil {
			l.Logf("view without workloads: %v", err)
		} else if w != nil {
			workloads = w
		}
	}
	usage, window = recent(usage, window, idle)
	res := analyze.Analyze(snap, usage, window, analyze.Options{IncludeSystem: true, Exceptions: rbac.ActiveExceptions(exceptions, now)})
	return View{Report: report.Build(res, now), Workloads: workloads, GeneratedAt: now}, nil
}

// recent keeps the usage last seen within idle before the window's end and
// starts the window there. The end, not the clock, anchors it, so a stopped
// collector still gives a meaningful view.
func recent(usage []rbac.Usage, w rbac.Window, idle time.Duration) ([]rbac.Usage, rbac.Window) {
	from := w.End.Add(-idle)
	if idle <= 0 || !from.After(w.Start) {
		return usage, w
	}
	var kept []rbac.Usage
	for _, u := range usage {
		if !u.LastSeen.Before(from) {
			kept = append(kept, u)
		}
	}
	w.ObservedFrom, w.Start = w.Start, from
	return kept, w
}

func readStore(ctx context.Context, path, cluster string) ([]rbac.Usage, rbac.Window, []rbac.Exception, error) {
	st, err := store.OpenReadOnly(path)
	if err != nil {
		return nil, rbac.Window{}, nil, err
	}
	defer st.Close()
	usage, w, err := st.Usage(ctx, cluster)
	// The collector creates the file a moment before its schema.
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return nil, rbac.Window{}, nil, fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	if err != nil {
		return nil, w, nil, err
	}
	exceptions, err := st.Exceptions(ctx, cluster)
	return usage, w, exceptions, err
}

const (
	// retry is how soon a view is rebuilt after a failure, or while the
	// collector has recorded nothing, instead of waiting a whole refresh.
	retry       = 10 * time.Second
	loadTimeout = 2 * time.Minute
	csp         = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)

// idlePresets are the thresholds GET /api/v1/view?idle= accepts. The list is
// fixed, so the cache holds at most one view per preset.
var idlePresets = map[string]time.Duration{
	"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
}

const idleNames = "1h, 6h, 24h, 7d, 30d"

// Server answers with the view cached as gzipped JSON, one per idle preset
// ("" for the whole window). Each is built lazily by one computation that
// concurrent requests share, and every cached view is rebuilt after Refresh,
// or at once after an exception is written.
type Server struct {
	Auth auth.Mode
	Load func(ctx context.Context, idle time.Duration) (View, error)
	// Exceptions holds the served cluster's exceptions.
	Exceptions *Exceptions
	// ReadOnly refuses writes with 405 and tells the page to offer none.
	ReadOnly bool
	Refresh  time.Duration
	Now      func() time.Time
	Logf     func(format string, args ...any)

	flight singleflight.Group
	mu     sync.Mutex
	views  map[string]result
	// period ends when every cached view goes stale together.
	period time.Time
	// gen counts exception writes. A view built from an older generation
	// is stale, and one whose build began before a write is not cached.
	gen uint64
}

func (s *Server) Handler() http.Handler {
	files, err := fs.Sub(web, "web")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/view", s.serveView)
	mux.HandleFunc("GET /api/v1/exceptions", s.listExceptions)
	mux.HandleFunc("POST /api/v1/exceptions", s.writer(s.createException))
	mux.HandleFunc("DELETE /api/v1/exceptions/{id}", s.writer(s.deleteException))
	// Not the file server: its errors drop Cache-Control.
	mux.HandleFunc("GET /api/", http.NotFound)
	mux.HandleFunc("GET /auth/", http.NotFound)
	mux.Handle("GET /", http.FileServerFS(files))
	return headers(s.Auth.Name(), s.ReadOnly, s.Auth.Handler(mux))
}

func headers(mode string, readOnly bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-KRG-Auth", mode)
		h.Set("X-KRG-Read-Only", strconv.FormatBool(readOnly))
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveView(w http.ResponseWriter, r *http.Request) {
	preset := r.URL.Query().Get("idle")
	if _, ok := idlePresets[preset]; preset != "" && !ok {
		jsonError(w, http.StatusBadRequest, "idle must be one of "+idleNames)
		return
	}
	body, err := s.view(r.Context(), preset)
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Vary", "Accept-Encoding")
	if acceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write(body)
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	io.Copy(w, zr)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		coding, params, _ := strings.Cut(part, ";")
		if strings.TrimSpace(coding) != "gzip" {
			continue
		}
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			q, _ = strconv.ParseFloat(v, 64)
		}
		return q > 0
	}
	return false
}

// view returns the cached body for an idle preset, rebuilding it when it is
// stale. A request that gives up stops waiting but does not cancel the
// shared rebuild.
func (s *Server) view(ctx context.Context, preset string) ([]byte, error) {
	c, fresh, gen := s.cached(preset)
	if fresh {
		return c.body, c.err
	}
	// A request after a write never joins a build that began before it.
	ch := s.flight.DoChan(fmt.Sprintf("%s@%d", preset, gen), func() (any, error) {
		if c, fresh, _ := s.cached(preset); fresh {
			return c.body, c.err
		}
		return s.rebuild(preset, gen)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type result struct {
	body    []byte
	err     error
	expires time.Time
	gen     uint64
}

func (s *Server) cached(preset string) (result, bool, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.views[preset]
	return c, (c.body != nil || c.err != nil) && c.gen == s.gen && s.Now().Before(c.expires), s.gen
}

// invalidate makes every cached view stale, keeping each body to serve if
// its rebuild fails.
func (s *Server) invalidate() {
	s.mu.Lock()
	s.gen++
	s.mu.Unlock()
}

func (s *Server) rebuild(preset string, gen uint64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	v, err := s.Load(ctx, idlePresets[preset])
	var body []byte
	if err == nil {
		body, err = encode(v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if !now.Before(s.period) {
		s.period = now.Add(s.Refresh)
	}
	if s.views == nil {
		s.views = map[string]result{}
	}
	if err != nil {
		s.Logf("view: %v", err)
		last := s.views[preset]
		last.expires, last.gen = now.Add(retry), gen
		if last.body == nil {
			last.err = err
		}
		s.views[preset] = last
		// Keep serving the last good view, if there is one.
		return last.body, last.err
	}
	expires := s.period
	if v.Report.Window.EventsSeen == 0 && now.Add(retry).Before(expires) {
		expires = now.Add(retry)
	}
	// Built from an older generation, it is still the newest body to fall
	// back on, but stale at once.
	s.views[preset] = result{body: body, expires: expires, gen: gen}
	return body, nil
}

func encode(v View) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Health answers /healthz with 200 while the process serves.
func Health() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

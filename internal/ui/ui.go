// Package ui serves the read-only web UI: the embedded front end and
// GET /api/v1/view, behind one of the auth modes.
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

func (l *Loader) Load(ctx context.Context) (View, error) {
	now := l.Now().UTC()
	empty := View{Report: report.Build(analyze.Result{Window: rbac.Window{Cluster: l.Cluster}}, now),
		Workloads: []kube.Workload{}, GeneratedAt: now}
	usage, window, err := readStore(ctx, l.DB, l.Cluster)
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
	res := analyze.Analyze(snap, usage, window, analyze.Options{IncludeSystem: true})
	return View{Report: report.Build(res, now), Workloads: workloads, GeneratedAt: now}, nil
}

func readStore(ctx context.Context, path, cluster string) ([]rbac.Usage, rbac.Window, error) {
	st, err := store.OpenReadOnly(path)
	if err != nil {
		return nil, rbac.Window{}, err
	}
	defer st.Close()
	usage, w, err := st.Usage(ctx, cluster)
	// The collector creates the file a moment before its schema.
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return nil, rbac.Window{}, fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	return usage, w, err
}

const (
	// retry is how soon a view is rebuilt after a failure, or while the
	// collector has recorded nothing, instead of waiting a whole refresh.
	retry       = 10 * time.Second
	loadTimeout = 2 * time.Minute
	csp         = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)

// Server answers with the view cached as gzipped JSON. It is rebuilt at most
// once per Refresh, by one computation that concurrent requests share.
type Server struct {
	Auth    auth.Mode
	Load    func(ctx context.Context) (View, error)
	Refresh time.Duration
	Now     func() time.Time
	Logf    func(format string, args ...any)

	flight  singleflight.Group
	mu      sync.Mutex
	last    result
	expires time.Time
}

func (s *Server) Handler() http.Handler {
	files, err := fs.Sub(web, "web")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/view", s.serveView)
	// Not the file server: its errors drop Cache-Control.
	mux.HandleFunc("GET /api/", http.NotFound)
	mux.HandleFunc("GET /auth/", http.NotFound)
	mux.Handle("GET /", http.FileServerFS(files))
	return headers(s.Auth.Name(), s.Auth.Handler(mux))
}

func headers(mode string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-KRG-Auth", mode)
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveView(w http.ResponseWriter, r *http.Request) {
	body, err := s.view(r.Context())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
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

// view returns the cached body, rebuilding it when it is stale. A request
// that gives up stops waiting but does not cancel the shared rebuild.
func (s *Server) view(ctx context.Context) ([]byte, error) {
	if c, fresh := s.cached(); fresh {
		return c.body, c.err
	}
	ch := s.flight.DoChan("view", func() (any, error) {
		if c, fresh := s.cached(); fresh {
			return c.body, c.err
		}
		return s.rebuild()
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
	body []byte
	err  error
}

func (s *Server) cached() (result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, (s.last.body != nil || s.last.err != nil) && s.Now().Before(s.expires)
}

func (s *Server) rebuild() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	v, err := s.Load(ctx)
	var body []byte
	if err == nil {
		body, err = encode(v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if err != nil {
		s.Logf("view: %v", err)
		s.expires = now.Add(retry)
		if s.last.body != nil {
			// Keep serving the last good view.
			return s.last.body, nil
		}
		s.last.err = err
		return nil, err
	}
	ttl := s.Refresh
	if v.Report.Window.EventsSeen == 0 {
		ttl = min(ttl, retry)
	}
	s.last, s.expires = result{body: body}, now.Add(ttl)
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

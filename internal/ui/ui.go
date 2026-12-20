// Package ui serves the web UI: the embedded front end, GET /api/v1/view
// and the exceptions API, behind one of the auth modes. Exceptions are the
// only thing it writes.
package ui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"slices"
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

// View is the body of GET /api/v1/view. Until the collector has counted a
// request, Report holds only the window.
type View struct {
	Report report.Report `json:"report"`
	// Unusable says why the stored events, which credited no request, give
	// no report.
	Unusable  string          `json:"unusable,omitempty"`
	Workloads []kube.Workload `json:"workloads"`
	// WorkloadsRead is false when the workloads were not listed: RBAC came
	// from a file, or listing them failed. An identity without a workload
	// then may still run pods.
	WorkloadsRead bool `json:"workloadsRead"`
	// Coverage is how much of the whole window the audit log covered.
	Coverage    Coverage  `json:"coverage"`
	GeneratedAt time.Time `json:"generatedAt"`
	// IdlePresets are the thresholds ?idle= accepts, shortest first.
	IdlePresets []Length `json:"idlePresets"`
	// ExceptionDurations are the durations an exception may be set for,
	// shortest first; 0 seconds never lapses.
	ExceptionDurations []Length `json:"exceptionDurations"`
	// DataLoss are the report's confidence lines that say activity is
	// missing from the window, which the page puts in front.
	DataLoss []string `json:"dataLoss,omitempty"`
	// Used are the requests each rule allowed, for the rules that allowed any.
	Used []RuleUse `json:"used,omitempty"`
	// Earlier are, with an idle threshold, the requests each rule allowed
	// before it: when a permission idle that long was last used.
	Earlier []RuleUse `json:"earlier,omitempty"`
	// OtherClusters are the clusters with events in the database while the
	// served one has none: a likely wrong --cluster.
	OtherClusters []string `json:"otherClusters,omitempty"`
}

// Coverage splits the window's span, in seconds: the time the audit log
// covered, the time the collector did not read, and the time in which
// nothing was written.
type Coverage struct {
	Covered int64 `json:"covered"`
	Unread  int64 `json:"unread"`
	Quiet   int64 `json:"quiet"`
}

func coverage(w rbac.Window) Coverage {
	covered, unread, quiet := w.Coverage()
	return Coverage{Covered: int64(covered / time.Second), Unread: int64(unread / time.Second), Quiet: int64(quiet / time.Second)}
}

// RuleUse is what one rule, through one binding, allowed a subject.
type RuleUse struct {
	Subject   rbac.Subject    `json:"subject"`
	Binding   rbac.ObjectRef  `json:"binding"`
	RuleIndex int             `json:"ruleIndex"`
	Observed  []rbac.Observed `json:"observed"`
}

type useKey struct {
	subject   rbac.Subject
	binding   rbac.ObjectRef
	ruleIndex int
}

// ruleUses lists what each rule allowed, for the rules keep accepts.
func ruleUses(res analyze.Result, keep func(rbac.Grant) bool) []RuleUse {
	var out []RuleUse
	for _, f := range res.Findings {
		if len(f.Observed) > 0 && keep(f.Grant) {
			out = append(out, RuleUse{Subject: f.Grant.Subject, Binding: f.Grant.Binding, RuleIndex: f.Grant.RuleIndex, Observed: f.Observed})
		}
	}
	return out
}

// shown accepts the rules whose requests the page names: a wildcard's, a
// dangerous rule's to narrow, and one used before an idle threshold, whose
// "last used" line the page shows only when nothing was used since. The
// page reads no other rule's requests, and they were most of the view.
func shown(res analyze.Result, earlier []RuleUse) func(rbac.Grant) bool {
	named := map[useKey]bool{}
	for _, r := range res.Risks.Narrow {
		named[useKey{r.Subject, r.Binding, r.RuleIndex}] = true
	}
	for _, u := range earlier {
		named[useKey{u.Subject, u.Binding, u.RuleIndex}] = true
	}
	return func(g rbac.Grant) bool {
		r := g.Rule
		return named[useKey{g.Subject, g.Binding, g.RuleIndex}] || slices.Contains(r.Verbs, "*") || slices.Contains(r.Resources, "*") ||
			slices.Contains(r.APIGroups, "*") || slices.Contains(r.NonResourceURLs, "*")
	}
}

func all(rbac.Grant) bool { return true }

// Length is a named length the API accepts.
type Length struct {
	Name    string `json:"name"`
	Seconds int64  `json:"seconds"`
}

func lengths(list []Length) map[string]time.Duration {
	m := map[string]time.Duration{}
	for _, l := range list {
		m[l.Name] = time.Duration(l.Seconds) * time.Second
	}
	return m
}

func names(list []Length) string {
	var out []string
	for _, l := range list {
		out = append(out, l.Name)
	}
	return strings.Join(out, ", ")
}

// Inputs are what every view is derived from. They are read once per
// refresh, and each idle preset's view is computed from them in memory.
type Inputs struct {
	Cluster    string
	Usage      []rbac.Usage
	Window     rbac.Window
	Exceptions []rbac.Exception
	Snapshot   rbac.Snapshot
	Workloads  []kube.Workload
	// WorkloadsRead is set when the workloads were listed.
	WorkloadsRead bool
	// OtherClusters are set only while the cluster has no events.
	OtherClusters []string
	// At is when they were read: views are dated by it and exceptions lapse by it.
	At time.Time
}

// Loader reads the Inputs from the store, the RBAC snapshot and the workloads.
type Loader struct {
	DB, Cluster string
	Snapshot    func(ctx context.Context) (rbac.Snapshot, error)
	// Workloads may be nil (no API access); the view then has none.
	Workloads func(ctx context.Context) ([]kube.Workload, error)
	Now       func() time.Time
	Logf      func(format string, args ...any)

	mu sync.Mutex
	// told is the list of other clusters last logged, so each change is logged once.
	told string
}

// Fetch reads the inputs. Until the collector has counted a request they
// hold only the cluster's name and window, and neither the snapshot nor the
// workloads are read.
func (l *Loader) Fetch(ctx context.Context) (Inputs, error) {
	in := Inputs{Cluster: l.Cluster, Window: rbac.Window{Cluster: l.Cluster}, Workloads: []kube.Workload{}, At: l.Now().UTC()}
	usage, window, exceptions, others, err := readStore(ctx, l.DB, l.Cluster)
	if errors.Is(err, fs.ErrNotExist) {
		return in, nil
	}
	if err != nil {
		return Inputs{}, err
	}
	if window.EventsCounted == 0 {
		in.Window = window
		if window.EventsSeen == 0 {
			in.Window = rbac.Window{Cluster: l.Cluster}
			in.OtherClusters = others
			l.tell(others)
		}
		return in, nil
	}
	if in.Snapshot, err = l.Snapshot(ctx); err != nil {
		return Inputs{}, fmt.Errorf("read RBAC snapshot: %w", err)
	}
	if l.Workloads != nil {
		if w, err := l.Workloads(ctx); err != nil {
			l.Logf("view without workloads: %v", err)
		} else {
			in.WorkloadsRead = true
			if w != nil {
				in.Workloads = w
			}
		}
	}
	in.Usage, in.Window, in.Exceptions = usage, window, exceptions
	return in, nil
}

// tell logs the clusters the database holds instead of the served one, once
// per change.
func (l *Loader) tell(others []string) {
	list := strings.Join(others, ", ")
	l.mu.Lock()
	defer l.mu.Unlock()
	if list == l.told {
		return
	}
	l.told = list
	if list != "" {
		l.Logf("no events for cluster %q in %s; it holds events for %s: pass one of those to --cluster", l.Cluster, l.DB, list)
	}
}

// View derives the view. With idle > 0 a permission counts as used only if
// it was used within idle before the window's end. It only reads in, so
// views for several presets can be derived from the same inputs at once.
func (in Inputs) View(idle time.Duration) View {
	v := View{Workloads: in.Workloads, WorkloadsRead: in.WorkloadsRead, Coverage: coverage(in.Window), GeneratedAt: in.At,
		IdlePresets: idleList, ExceptionDurations: durationList}
	if in.Window.EventsCounted == 0 {
		v.Report = report.Build(analyze.Result{Window: in.Window}, in.At)
		v.Unusable = report.NothingCounted(in.Window)
		v.OtherClusters = in.OtherClusters
		return v
	}
	usage, older, window := recent(in.Usage, in.Window, idle)
	res := analyze.Analyze(in.Snapshot, usage, window, analyze.Options{IncludeSystem: true, Exceptions: rbac.ActiveExceptions(in.Exceptions, in.At), Idle: idle})
	v.Report = report.Build(res, in.At)
	v.DataLoss = report.DataLoss(window)
	if len(older) > 0 {
		v.Earlier = ruleUses(analyze.Analyze(in.Snapshot, older, in.Window, analyze.Options{IncludeSystem: true}), all)
	}
	v.Used = ruleUses(res, shown(res, v.Earlier))
	return v
}

// recent keeps the usage last seen within idle of covered time before the
// window's end and starts the window there; older is the rest. Stretches the
// log was not read or held nothing do not count toward idle. The end, not
// the clock, anchors it, so a stopped collector still gives a meaningful view.
func recent(usage []rbac.Usage, w rbac.Window, idle time.Duration) (kept, older []rbac.Usage, _ rbac.Window) {
	from := w.CoveredSince(idle)
	if idle <= 0 || !from.After(w.Start) {
		return usage, nil, w
	}
	for _, u := range usage {
		if u.LastSeen.Before(from) {
			older = append(older, u)
		} else {
			kept = append(kept, u)
		}
	}
	w.ObservedFrom, w.Start = w.Start, from
	return kept, older, w
}

func readStore(ctx context.Context, path, cluster string) ([]rbac.Usage, rbac.Window, []rbac.Exception, []string, error) {
	st, err := store.OpenReadOnly(path)
	if err != nil {
		return nil, rbac.Window{}, nil, nil, err
	}
	defer st.Close()
	usage, w, err := st.Usage(ctx, cluster)
	// The collector creates the file a moment before its schema.
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return nil, rbac.Window{}, nil, nil, fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	if err != nil {
		return nil, w, nil, nil, err
	}
	var others []string
	if w.EventsSeen == 0 {
		if others, err = st.Clusters(ctx); err != nil {
			return nil, w, nil, nil, err
		}
	}
	exceptions, err := st.Exceptions(ctx, cluster)
	return usage, w, exceptions, others, err
}

const (
	// retry is how soon a view is rebuilt after a failure, or while the
	// collector has counted nothing, instead of waiting a whole refresh.
	retry       = 10 * time.Second
	loadTimeout = 2 * time.Minute
	csp         = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)

// idleList holds the thresholds GET /api/v1/view?idle= accepts. The list is
// fixed, so the cache holds at most one view per preset. A week is the page's
// default: weekly jobs are the longest common regular cadence, so 3 days
// flags them and a month delays every finding by a month.
var (
	idleList    = []Length{{"3d", 3 * 24 * 3600}, {"7d", 7 * 24 * 3600}, {"30d", 30 * 24 * 3600}}
	idlePresets = lengths(idleList)
)

// Server answers with views cached as gzipped JSON, one per idle preset
// ("" for the whole window), all derived from one read of the inputs per
// refresh. The read and each view are built by one computation that
// concurrent requests share. An exception write rereads only the exceptions
// and drops the views derived before it.
type Server struct {
	Auth auth.Mode
	// Fetch reads the inputs every view is derived from.
	Fetch func(ctx context.Context) (Inputs, error)
	// Exceptions holds the served cluster's exceptions.
	Exceptions *Exceptions
	// ReadOnly refuses writes with 405 and tells the page to offer none.
	ReadOnly bool
	Refresh  time.Duration
	Now      func() time.Time
	Logf     func(format string, args ...any)

	flight singleflight.Group
	mu     sync.Mutex
	cur    *inputs
	// gen counts exception writes. Inputs whose exceptions were read before
	// the latest write are stale.
	gen uint64
}

// body is a response kept gzipped, with the entity tag of each encoding.
type body struct {
	gz []byte
	// plain is the uncompressed bytes of a static file; a view is
	// decompressed for the rare client without gzip.
	plain         []byte
	gzTag, rawTag string
}

// inputs are the current Inputs and the views derived from them so far.
type inputs struct {
	in Inputs
	// err is the last read's error while no read has succeeded; in is then empty.
	err     error
	expires time.Time
	gen     uint64
	views   map[string]body
}

func (s *Server) Handler() http.Handler {
	files, err := staticFiles()
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/view", s.serveView)
	mux.HandleFunc("GET /api/v1/exceptions", s.listExceptions)
	mux.HandleFunc("POST /api/v1/exceptions", s.writer(s.createException))
	mux.HandleFunc("DELETE /api/v1/exceptions/{id}", s.writer(s.deleteException))
	mux.HandleFunc("DELETE /api/v1/exceptions", s.writer(s.deleteExceptions))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		f, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", f.ctype)
		// Revalidated on every load, so a new build is picked up at once.
		w.Header().Set("Cache-Control", "no-cache")
		respond(w, r, f.body)
	})
	return headers(s.Auth.Name(), s.ReadOnly, s.Auth.Handler(mux))
}

type file struct {
	ctype string
	body
}

// staticFiles reads the front end once, each file gzipped where that makes
// it smaller. "/" serves index.html.
func staticFiles() (map[string]file, error) {
	out := map[string]file{}
	err := fs.WalkDir(web, "web", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		plain, err := web.ReadFile(name)
		if err != nil {
			return err
		}
		f := file{ctype: mime.TypeByExtension(path.Ext(name)), body: body{plain: plain, rawTag: etag(plain)}}
		if f.ctype == "" {
			f.ctype = http.DetectContentType(plain)
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(plain); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		if buf.Len() < len(plain) {
			f.gz, f.gzTag = buf.Bytes(), etag(buf.Bytes())
		}
		out[strings.TrimPrefix(name, "web")] = f
		return nil
	})
	out["/"] = out["/index.html"]
	return out, err
}

func etag(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}

// respond answers with b gzipped when the client accepts it, and with 304
// when the client already holds that encoding's entity tag.
func respond(w http.ResponseWriter, r *http.Request, b body) {
	h := w.Header()
	gz := b.gz != nil && acceptsGzip(r.Header.Get("Accept-Encoding"))
	tag := b.rawTag
	if gz {
		tag = b.gzTag
	}
	if b.gz != nil {
		h.Set("Vary", "Accept-Encoding")
	}
	h.Set("ETag", tag)
	if noneMatch(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	switch {
	case gz:
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(b.gz)))
		_, _ = w.Write(b.gz)
	case b.plain != nil:
		h.Set("Content-Length", strconv.Itoa(len(b.plain)))
		_, _ = w.Write(b.plain)
	default:
		zr, err := gzip.NewReader(bytes.NewReader(b.gz))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer zr.Close()
		_, _ = io.Copy(w, zr) //nolint:gosec // G110: the stream is the binary's own embedded asset, compressed at startup
	}
}

// noneMatch reports whether an If-None-Match header names tag, compared
// weakly as RFC 9110 asks.
func noneMatch(header, tag string) bool {
	for _, t := range strings.Split(header, ",") {
		if t = strings.TrimSpace(t); t == "*" || strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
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
		jsonError(w, http.StatusBadRequest, "idle must be one of "+names(idleList))
		return
	}
	b, err := s.view(r.Context(), preset)
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	respond(w, r, b)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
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

// view returns the cached body for an idle preset, deriving it when it is
// missing or stale. A request that gives up stops waiting but does not
// cancel the shared computation.
func (s *Server) view(ctx context.Context, preset string) (body, error) {
	s.mu.Lock()
	cur, gen := s.cur, s.gen
	fresh := cur != nil && cur.gen == gen && s.Now().Before(cur.expires)
	var b body
	if fresh {
		b = cur.views[preset]
	}
	s.mu.Unlock()
	if fresh && cur.err != nil {
		return body{}, cur.err
	}
	if b.gz != nil {
		return b, nil
	}
	// A request after a write never joins a computation that began before it.
	ch := s.flight.DoChan(fmt.Sprintf("view %s@%d", preset, gen), func() (any, error) { return s.derive(preset, gen) })
	select {
	case res := <-ch:
		if res.Err != nil {
			return body{}, res.Err
		}
		return res.Val.(body), nil
	case <-ctx.Done():
		return body{}, ctx.Err()
	}
}

func (s *Server) derive(preset string, gen uint64) (body, error) {
	cur, err := s.current(gen)
	if err != nil {
		return body{}, err
	}
	s.mu.Lock()
	b := cur.views[preset]
	s.mu.Unlock()
	if b.gz != nil {
		return b, nil
	}
	if b, err = encode(cur.in.View(idlePresets[preset])); err != nil {
		return body{}, err
	}
	// Derived from inputs that a write has since made stale, it is still
	// served to those waiting, but never from the cache.
	s.mu.Lock()
	cur.views[preset] = b
	s.mu.Unlock()
	return b, nil
}

// current returns the inputs for generation gen: the cached ones while they
// are fresh, with only their exceptions reread after a write, or a new read.
// A failed read keeps the last good inputs for retry; without any, its
// error is answered for retry.
func (s *Server) current(gen uint64) (*inputs, error) {
	v, err, _ := s.flight.Do(fmt.Sprintf("inputs@%d", gen), func() (any, error) {
		s.mu.Lock()
		cur, now := s.cur, s.Now()
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
		defer cancel()
		if cur != nil && cur.err == nil && now.Before(cur.expires) {
			// Inputs read after a later write serve an earlier request too.
			if cur.gen >= gen {
				return cur, nil
			}
			if s.Exceptions != nil {
				exceptions, err := s.Exceptions.list(ctx, now)
				if err == nil {
					in := cur.in
					in.Exceptions, in.At = exceptions, now.UTC()
					return s.replace(&inputs{in: in, expires: cur.expires, gen: gen, views: map[string]body{}}), nil
				}
				s.Logf("view: reread exceptions: %v", err)
			}
		}
		in, err := s.Fetch(ctx)
		now = s.Now()
		if err != nil {
			s.Logf("view: %v", err)
			if cur == nil || cur.err != nil {
				s.replace(&inputs{err: err, expires: now.Add(retry), gen: gen})
				return nil, err
			}
			keep := *cur
			keep.expires, keep.gen = now.Add(retry), gen
			return s.replace(&keep), nil
		}
		expires := now.Add(s.Refresh)
		if in.Window.EventsCounted == 0 && now.Add(retry).Before(expires) {
			expires = now.Add(retry)
		}
		return s.replace(&inputs{in: in, expires: expires, gen: gen, views: map[string]body{}}), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*inputs), nil
}

func (s *Server) replace(next *inputs) *inputs {
	s.mu.Lock()
	s.cur = next
	s.mu.Unlock()
	return next
}

// expire makes cur stale if it is still the cached inputs, so the next
// view reads them anew.
func (s *Server) expire(cur *inputs) {
	s.mu.Lock()
	if s.cur == cur {
		stale := *cur
		stale.expires = time.Time{}
		s.cur = &stale
	}
	s.mu.Unlock()
}

// invalidate makes the cached inputs stale, so the next view rereads the
// exceptions and derives its view again.
func (s *Server) invalidate() {
	s.mu.Lock()
	s.gen++
	s.mu.Unlock()
}

func encode(v View) (body, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	plain := sha256.New()
	if err := json.NewEncoder(io.MultiWriter(zw, plain)).Encode(v); err != nil {
		return body{}, err
	}
	if err := zw.Close(); err != nil {
		return body{}, err
	}
	return body{gz: buf.Bytes(), gzTag: etag(buf.Bytes()), rawTag: `"` + hex.EncodeToString(plain.Sum(nil)[:12]) + `"`}, nil
}

// Health answers /healthz with 200 while the process serves.
func Health() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

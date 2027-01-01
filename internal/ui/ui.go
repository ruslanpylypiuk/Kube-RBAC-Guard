// Package ui serves the web UI: the embedded front end, GET /api/v1/view,
// GET /api/v1/plan and the exceptions API, behind one of the auth modes.
// Exceptions are the only thing it writes.
package ui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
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
	Unusable string `json:"unusable,omitempty"`
	// Workloads are those with pods. Of one without any the page has only the
	// reason it gives its ServiceAccount's permissions.
	Workloads []Workload `json:"workloads"`
	// WorkloadsRead is false when the pods were not listed: RBAC came from a
	// file, or listing them failed. An identity without a workload
	// then may still run pods.
	WorkloadsRead bool `json:"workloadsRead"`
	// Coverage is how much of the whole window the audit log covered.
	Coverage    Coverage  `json:"coverage"`
	GeneratedAt time.Time `json:"generatedAt"`
	// IdlePresets are the thresholds ?idle= accepts, shortest first.
	IdlePresets []Length `json:"idlePresets"`
	// DefaultIdle is the threshold the page opens on when its link names none,
	// one of IdlePresets, or empty for the whole window.
	DefaultIdle string `json:"defaultIdle"`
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
	// Confined are the cluster-wide bindings that a plan narrows to some
	// namespaces, though nothing of them may be unused.
	Confined []analyze.Confined `json:"confined,omitempty"`
	// OtherClusters are the clusters with events in the database while the
	// served one has none: a likely wrong --cluster.
	OtherClusters []string `json:"otherClusters,omitempty"`
	// Held is set only on a view that proposes nothing, and says why.
	Held *Held `json:"held,omitempty"`
}

// Workload is a node of the page's map.
type Workload struct {
	Namespace      string   `json:"namespace"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	ServiceAccount string   `json:"serviceAccount"`
	Pods           []string `json:"pods"`
}

func nodes(workloads []rbac.Workload) []Workload {
	out := make([]Workload, 0, len(workloads))
	for _, w := range workloads {
		if len(w.Pods) > 0 {
			out = append(out, Workload{w.Namespace, w.Kind, w.Name, w.ServiceAccount, w.Pods})
		}
	}
	return out
}

// Held says why a view proposes nothing. Its reasons name times, not ages,
// so its bytes change only with the inputs; the page tells the ages from
// the two times.
type Held struct {
	// RBACReadAt is when RBAC was last read from the API with success, zero
	// for a cluster that has none stored, which has no view.
	RBACReadAt time.Time `json:"rbacReadAt,omitzero"`
	// WindowEnd is the end of the audit log the view reads.
	WindowEnd time.Time `json:"windowEnd"`
	Reasons   []string  `json:"reasons"`
	// StaleRBAC is set when RBAC is too old, or of no known age, and not only
	// the audit log behind it.
	StaleRBAC bool `json:"staleRBAC,omitempty"`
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
	// Dates are since when Snapshot grants what it grants. Every view goes by
	// them.
	Dates     *rbac.History
	Workloads rbac.Workloads
	// OtherClusters are set only while the cluster has no events.
	OtherClusters []string
	// At is when they were read: views are dated by it and exceptions lapse by it.
	At time.Time
	// CheckedAt is when the collector last read stored RBAC from the API, by
	// the database's clock, and Age how old that was at the read, negative for
	// one dated after the database's time. Both are zero for RBAC read by Fetch.
	CheckedAt time.Time
	Age       time.Duration
	// Warning is set while a later read failed and these inputs are kept
	// instead: the views put it before the other warnings.
	Warning string
}

// Loader reads the Inputs from the store, the RBAC snapshot and the workloads.
type Loader struct {
	DB, Cluster string
	// PasswordFile holds a Postgres database's password.
	PasswordFile string
	Snapshot     func(ctx context.Context) (rbac.Snapshot, error)
	// FromFile is set when Snapshot reads a file.
	FromFile bool
	// Workloads may be nil (no API access); the view then has none.
	Workloads func(ctx context.Context) (rbac.Workloads, error)
	// AuditPolicies are added to those that the collector stored.
	AuditPolicies []rbac.AuditPolicy
	Now           func() time.Time
	Logf          func(format string, args ...any)

	mu sync.Mutex
	// told is the list of other clusters last logged, so each change is logged once.
	told string
}

// Fetch reads the inputs. Until the collector has counted a request they
// hold only the cluster's name and window, and neither the snapshot nor the
// workloads are read.
func (l *Loader) Fetch(ctx context.Context) (Inputs, error) {
	in := Inputs{Cluster: l.Cluster, Window: rbac.Window{Cluster: l.Cluster}, At: l.Now().UTC()}
	st, err := store.OpenReadOnly(l.DB, store.PasswordFile(l.PasswordFile))
	if errors.Is(err, fs.ErrNotExist) {
		return in, nil
	}
	if err != nil {
		return Inputs{}, dbError(l.DB, err)
	}
	defer st.Close()
	d, err := store.UsageAfter(ctx, st, l.Cluster, func(ctx context.Context) (store.CurrentRBAC, error) {
		err := l.readCluster(ctx, &in)
		return store.CurrentRBAC{Snapshot: in.Snapshot, FromFile: l.FromFile}, err
	})
	// The collector creates the file a moment before its schema.
	if errors.Is(err, store.ErrNoSchema) {
		return in, nil
	}
	if err != nil {
		return Inputs{}, dbError(l.DB, err)
	}
	in.Usage, in.Window, in.Dates = d.Usage, d.Window, d.Dates
	in.Window.AuditPolicies = append(in.Window.AuditPolicies, l.AuditPolicies...)
	if d.Window.EventsSeen == 0 {
		in.Window = rbac.Window{Cluster: l.Cluster}
		if in.OtherClusters, err = st.Clusters(ctx); err != nil {
			return Inputs{}, dbError(l.DB, err)
		}
		l.tell(in.OtherClusters)
	}
	if d.Window.EventsCounted == 0 {
		return in, nil
	}
	if in.Exceptions, err = st.Exceptions(ctx, l.Cluster); err != nil {
		return Inputs{}, dbError(l.DB, err)
	}
	return in, nil
}

// readCluster reads the snapshot and the workloads into in, at once. Without
// the snapshot there is no view, so its failure stops the workloads.
func (l *Loader) readCluster(ctx context.Context, in *Inputs) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workloads rbac.Workloads
	var werr error
	var wg sync.WaitGroup
	if l.Workloads != nil {
		wg.Go(func() { workloads, werr = l.Workloads(ctx) })
	}
	var err error
	in.Snapshot, err = l.Snapshot(ctx)
	if err != nil {
		cancel()
	}
	wg.Wait()
	if err != nil {
		return &readError{what: "the cluster's RBAC", err: err}
	}
	if werr != nil {
		l.Logf("view without workloads: %v", werr)
		return nil
	}
	in.Workloads = workloads
	return nil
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
func (in Inputs) View(idle time.Duration) View { return in.view(idle, nil) }

// view derives the view, which proposes nothing when held is set.
func (in Inputs) view(idle time.Duration, held *Held) (v View) {
	v = View{Workloads: nodes(in.Workloads.Items), WorkloadsRead: in.Workloads.PodsRead(), Coverage: coverage(in.Window), GeneratedAt: in.At,
		IdlePresets: idleList, DefaultIdle: defaultIdle(in.Window), ExceptionDurations: durationList}
	defer func() {
		if in.Warning == "" {
			return
		}
		// after why nothing is proposed, which the report puts first
		at := 0
		if v.Held != nil {
			at = len(v.Held.Reasons)
		}
		v.Report.Warnings = slices.Insert(v.Report.Warnings, at, in.Warning)
	}()
	if in.Window.EventsCounted == 0 {
		v.Report = report.Build(analyze.Result{Window: in.Window}, in.At)
		v.Unusable = report.NothingCounted(in.Window)
		v.OtherClusters = in.OtherClusters
		return v
	}
	var hold []string
	if held != nil {
		hold, v.Held = held.Reasons, held
	}
	usage, older, window := analyze.Recent(in.Usage, in.Window, idle)
	res := analyze.Analyze(in.Snapshot, usage, window, analyze.Options{IncludeSystem: true, Exceptions: rbac.ActiveExceptions(in.Exceptions, in.At), Idle: idle, Hold: hold, Dates: in.Dates, Workloads: in.Workloads})
	v.Report = report.Build(res, in.At)
	markSystem(v.Report.Subjects)
	v.DataLoss = report.DataLoss(window)
	if len(older) > 0 {
		v.Earlier = ruleUses(analyze.Analyze(in.Snapshot, older, in.Window, analyze.Options{IncludeSystem: true, Dates: in.Dates}), all)
	}
	v.Used = ruleUses(res, shown(res, v.Earlier))
	v.Confined = res.Confined
	return v
}

// markSystem widens the report's system subjects to what the page hides until
// asked: every user and group named with the prefix Kubernetes keeps for
// itself, such as system:authenticated, but no ServiceAccount, which bears it in
// its username. The page and the overview's summaries both go by this mark
// alone.
func markSystem(subjects []report.SubjectReport) {
	for i, s := range subjects {
		if s.Subject.Requester().Kind != rbac.KindServiceAccount && strings.HasPrefix(s.Subject.Name, "system:") {
			subjects[i].System = true
		}
	}
}

const (
	// retry is how soon a view is rebuilt after a failure, or while the
	// collector has counted nothing, instead of waiting a whole refresh.
	retry       = 10 * time.Second
	loadTimeout = 2 * time.Minute
	csp         = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)

// idleList holds the thresholds GET /api/v1/view?idle= accepts. The list is
// fixed, so the cache holds at most one view per preset.
var (
	idleList    = []Length{{"3d", 3 * 24 * 3600}, {"7d", 7 * 24 * 3600}, {"30d", 30 * 24 * 3600}}
	idlePresets = lengths(idleList)
)

// week is the page's default threshold. Weekly jobs are the longest common
// regular cadence, so 3 days flags them and a month delays every finding by
// a month.
const week = "7d"

// defaultIdle is a week once the log covers one. Until then it is the whole
// window: a week would call nothing unused.
func defaultIdle(w rbac.Window) string {
	if covered, _, _ := w.Coverage(); covered < idlePresets[week] {
		return ""
	}
	return week
}

// Config is what every cluster is served with.
type Config struct {
	Auth auth.Mode
	// ReadOnly refuses writes with 405 and tells the page to offer none.
	ReadOnly bool
	Refresh  time.Duration
	// MaxRBACAge is how long after the last good read a view may propose
	// anything. Past it a request waits for a read, and when that fails the
	// view is held. Zero for RBAC that has no age, read from a file.
	MaxRBACAge time.Duration
	// MaxAuditLag is how long before the last good read the audit log may
	// end for a view to propose anything. Zero for RBAC read from a file.
	MaxAuditLag time.Duration
	Now         func() time.Time
	Logf        func(format string, args ...any)
}

// Server serves one cluster. It answers with views cached as gzipped JSON,
// one per idle preset ("" for the whole window), all derived from one read of
// the inputs per refresh. The read and each view are built by one computation
// that concurrent requests share. Once a read has succeeded no request waits
// for another: a refresh runs in the background while the views it replaces
// are served. An exception write rereads only the exceptions and drops the
// views derived before it.
type Server struct {
	Config
	// Cluster is the served cluster, the only one ?cluster= may name.
	Cluster string
	// Fetch reads the inputs every view is derived from.
	Fetch func(ctx context.Context) (Inputs, error)
	// Exceptions holds the cluster's exceptions. Inputs whose exceptions were
	// read before its latest write are stale.
	Exceptions *Exceptions

	flight singleflight.Group
	mu     sync.Mutex
	cur    *inputs
	// refreshing is set while a read runs in the background; bg tracks it.
	refreshing bool
	bg         sync.WaitGroup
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
	// readAt is when RBAC was last read from the API: when a read last
	// succeeded, or for stored RBAC when its collector last checked it, by the
	// database's clock. A read that finds nothing changed keeps in, its date
	// and its views, and moves readAt.
	readAt time.Time
	// since is readAt by this server's clock, which ages count from. It is
	// zero when the age of stored RBAC is not known.
	since time.Time
	// stored is set for RBAC a collector stored.
	stored bool
	// err is the last read's error while no read has succeeded; in is then empty.
	err     error
	expires time.Time
	// gen is how many exception writes there were before the read.
	gen uint64
	// sum identifies what the views derive from, so a read of unchanged
	// data keeps them, their date and their entity tags.
	sum [sha256.Size]byte
	// failing is when reads began to fail while in is kept.
	failing time.Time
	// views are keyed by preset, and a held view by preset and heldKey.
	views map[string]body
}

// date sets when RBAC was read from the API: now, unless in holds RBAC that
// a collector stored.
func (cur *inputs) date(now time.Time) {
	cur.readAt, cur.since = now, now
	if cur.in.CheckedAt.IsZero() {
		return
	}
	cur.readAt, cur.since, cur.stored = cur.in.CheckedAt, cur.in.At.Add(-cur.in.Age), true
	if cur.in.Age < 0 {
		cur.since = time.Time{}
	}
}

// heldKey marks a held view in inputs.views. Its reasons name readAt, so
// it is never kept for inputs read at another time.
const heldKey = " held"

// Handler serves the page and the API of the one cluster.
func (s *Server) Handler() http.Handler { return s.handler(s.api(), false) }

// handler serves the page beside api, behind the sign-in. all tells the page
// that api answers for every cluster of a database.
func (c *Config) handler(api http.Handler, all bool) http.Handler {
	files, err := staticFiles(all)
	if err != nil {
		panic(err)
	}
	page := http.NewServeMux()
	page.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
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
	return headers(c.Auth.Name(), c.ReadOnly, c.Auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		page.ServeHTTP(w, r)
	})))
}

// api answers for the cluster. A request that names another gets 404.
func (s *Server) api() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/clusters", s.serveCluster)
	mux.HandleFunc("GET /api/v1/view", s.serveView)
	mux.HandleFunc("GET /api/v1/plan", s.servePlan)
	mux.HandleFunc("GET /api/v1/exceptions", s.listExceptions)
	mux.HandleFunc("POST /api/v1/exceptions", s.writer(s.createException))
	mux.HandleFunc("DELETE /api/v1/exceptions/{id}", s.writer(s.deleteException))
	mux.HandleFunc("DELETE /api/v1/exceptions", s.writer(s.deleteExceptions))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name := r.URL.Query().Get("cluster"); name != "" && name != s.Cluster {
			jsonError(w, http.StatusNotFound, fmt.Sprintf("no cluster %q here: this UI serves %q alone", name, s.Cluster))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type file struct {
	ctype string
	body
}

// allClusters marks index.html when the page has every cluster of a database
// to show, so it knows before its first request.
const allClusters = "<html data-all-clusters "

// staticFiles reads the front end once, each file gzipped where that makes
// it smaller. "/" serves index.html, marked with allClusters if all is set.
func staticFiles(all bool) (map[string]file, error) {
	out := map[string]file{}
	err := fs.WalkDir(web, "web", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		plain, err := web.ReadFile(name)
		if err != nil {
			return err
		}
		if all && name == "web/index.html" {
			plain = bytes.Replace(plain, []byte("<html "), []byte(allClusters), 1)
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
		readFailure(w, err)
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

// readFailure answers 503 with why the inputs could not be read, in words,
// and the raw error as detail.
func readFailure(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": failure(err), "detail": err.Error()})
}

func failure(err error) string {
	what, why := describe(err)
	return "Could not read " + what + ": " + why + "."
}

// readError is a failed read of one of the inputs.
type readError struct {
	what string
	err  error
	// db is set when the database failed, not the Kubernetes API.
	db bool
}

// dbError is err as a failed read of the database, unless it already says
// what could not be read.
func dbError(db string, err error) error {
	if _, ok := errors.AsType[*readError](err); ok {
		return err
	}
	return &readError{what: "the collector's database " + db, err: err, db: true}
}

func (e *readError) Error() string { return "read " + e.what + ": " + e.err.Error() }
func (e *readError) Unwrap() error { return e.err }

// describe says what could not be read and why, in a few words: a
// Kubernetes API error chain is long, and its last words rarely say what
// to do.
func describe(err error) (what, why string) {
	what = "the view's inputs"
	who := "the Kubernetes API"
	if re, ok := errors.AsType[*readError](err); ok {
		what = re.what
		if re.db {
			who = "the database"
		}
	}
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch netErr, isNet := errors.AsType[net.Error](err); {
	case errors.Is(err, context.DeadlineExceeded) || isNet && netErr.Timeout():
		why = who + " did not answer in time"
	case errors.Is(err, syscall.ECONNREFUSED):
		why = who + " refused the connection"
	case errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid):
		why = who + "'s certificate is not trusted"
	case apierrors.IsUnauthorized(err):
		why = who + " did not accept the credentials"
	case apierrors.IsForbidden(err):
		why = who + " refused access (" + apiMessage(err) + ")"
	default:
		var status apierrors.APIStatus
		if dns, ok := errors.AsType[*net.DNSError](err); ok {
			why = who + "'s host " + dns.Name + " was not found"
		} else if errors.As(err, &status) {
			why = who + " answered " + status.Status().Message
		} else {
			why = strings.TrimPrefix(err.Error(), "read "+what+": ")
		}
	}
	return what, why
}

func apiMessage(err error) string {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return status.Status().Message
	}
	return err.Error()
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
// missing. A request that gives up stops waiting but does not cancel the
// shared computation.
func (s *Server) view(ctx context.Context, preset string) (body, error) {
	cur, err := s.inputs(ctx)
	if err != nil {
		return body{}, err
	}
	held := s.held(cur, s.Now())
	key := preset
	if held != nil {
		key += heldKey
	}
	s.mu.Lock()
	b := cur.views[key]
	s.mu.Unlock()
	if b.gz != nil {
		return b, nil
	}
	// One derivation per view of these inputs: the key holds their address,
	// which no other inputs can take while the computation holds them.
	ch := s.flight.DoChan(fmt.Sprintf("view %s %p", key, cur), func() (any, error) {
		b, err := encode(cur.in.view(idlePresets[preset], held))
		if err != nil {
			return body{}, err
		}
		s.mu.Lock()
		cur.views[key] = b
		s.mu.Unlock()
		return b, nil
	})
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

// inputs returns the inputs to derive a view from. Once a read has
// succeeded they come at once, even when their refresh is due, which then
// runs in the background, unless the last good read is MaxRBACAge old:
// then the request waits for the read, as the first one does. After an
// exception write only the exceptions are reread first. Until a read
// succeeds a request waits for one, and a failed one is answered until its
// retry.
func (s *Server) inputs(ctx context.Context) (*inputs, error) {
	gen, now := s.Exceptions.written(), s.Now()
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	due := cur == nil || !now.Before(cur.expires)
	switch {
	case cur != nil && cur.err == nil && due && s.stale(cur, now):
		next, err := s.wait(ctx, "read", s.read)
		if err != nil {
			return nil, err
		}
		cur = next
	case cur != nil && cur.err == nil:
		if due {
			s.refresh()
		}
	case !due:
		return nil, cur.err
	default:
		return s.wait(ctx, "read", s.read)
	}
	if cur.gen >= gen {
		return cur, nil
	}
	// A request after a write never joins a reread that began before it.
	return s.wait(ctx, fmt.Sprintf("exceptions@%d", gen), func() (any, error) { return s.rereadExceptions(gen) })
}

// current returns inputs whose read is not due, for work that can wait for it.
func (s *Server) current(ctx context.Context) (*inputs, error) {
	s.mu.Lock()
	due := s.cur == nil || !s.Now().Before(s.cur.expires)
	s.mu.Unlock()
	if due {
		if _, err := s.wait(ctx, "read", s.read); err != nil {
			return nil, err
		}
	}
	return s.inputs(ctx)
}

// stale says RBAC was last read from the API MaxRBACAge or longer before now,
// or at a time nobody knows.
func (c *Config) stale(cur *inputs, now time.Time) bool { return c.staleSince(cur.since, now) }

func (c *Config) staleSince(since, now time.Time) bool {
	return c.MaxRBACAge > 0 && !now.Before(since.Add(c.MaxRBACAge))
}

// held says why a view of cur proposes nothing at now, or is nil. Stale
// RBAC: a read that was due has run first, so reads have failed since, or
// the collector that stores it has stopped. The audit log ends more than
// MaxAuditLag before RBAC was last read.
func (c *Config) held(cur *inputs, now time.Time) *Held {
	var reasons []string
	stale := c.stale(cur, now)
	if stale {
		why := "RBAC was last read at " + report.Stamp(cur.readAt) + ", and "
		switch {
		case cur.since.IsZero():
			why = "The stored RBAC is dated " + report.Stamp(cur.readAt) + ", after the database's own time, so its age is not known"
		case cur.stored && cur.failing.IsZero():
			why += "its collector has stored none since"
		default:
			why += "reads have failed since"
		}
		reasons = append(reasons, why+": the grants may have changed")
	}
	if why := report.AuditLag(cur.in.Window, cur.readAt, c.MaxAuditLag); why != "" {
		reasons = append(reasons, why)
	}
	if len(reasons) == 0 {
		return nil
	}
	return &Held{RBACReadAt: cur.readAt.UTC(), WindowEnd: cur.in.Window.End, Reasons: reasons, StaleRBAC: stale}
}

func (s *Server) wait(ctx context.Context, key string, fn func() (any, error)) (*inputs, error) {
	ch := s.flight.DoChan(key, fn)
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*inputs), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// refresh starts a read in the background unless one is running.
func (s *Server) refresh() {
	s.mu.Lock()
	if s.refreshing {
		s.mu.Unlock()
		return
	}
	s.refreshing = true
	s.bg.Add(1)
	s.mu.Unlock()
	ch := s.flight.DoChan("read", s.read)
	go func() {
		<-ch
		s.mu.Lock()
		s.refreshing = false
		s.mu.Unlock()
		s.bg.Done()
	}()
}

// read reads the inputs anew. Data unchanged since the last read keeps the
// views derived from it. A failure keeps the last good inputs, with a
// warning, and is retried soon; without any, its error is answered until
// then.
func (s *Server) read() (any, error) {
	gen := s.Exceptions.written()
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	in, err := s.Fetch(ctx)
	now := s.Now()
	var sum [sha256.Size]byte
	if err == nil {
		sum = digest(in)
	} else {
		s.Logf("view: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.cur
	good := cur != nil && cur.err == nil
	switch {
	case err != nil && !good:
		s.cur = &inputs{err: err, expires: now.Add(retry), gen: gen}
		return nil, err
	case err != nil:
		kept := *cur
		kept.expires = now.Add(retry)
		if kept.failing.IsZero() {
			kept.failing = now
		}
		what, why := describe(err)
		warning := fmt.Sprintf("Could not read %s since %s: %s. This shows what was read at %s, and the server tries again every %s.",
			what, report.Stamp(kept.failing), why, report.Stamp(cur.in.At), analyze.Short(retry))
		if warning != cur.in.Warning {
			kept.in.Warning = warning
			kept.sum, kept.views = digest(kept.in), map[string]body{}
		}
		s.cur = &kept
		return s.cur, nil
	}
	expires, soon := now.Add(s.Refresh), now.Add(retry)
	if in.Window.EventsCounted == 0 && soon.Before(expires) {
		expires = soon
	}
	next := &inputs{in: in, gen: gen, sum: sum, views: map[string]body{}}
	next.date(now)
	// Stored RBAC may pass its limit before the refresh is due, or have passed
	// it already. It is read again then: its collector may have stored it anew.
	if limit := next.since.Add(s.MaxRBACAge); next.stored && s.MaxRBACAge > 0 && limit.Before(expires) {
		if expires = limit; limit.Before(soon) {
			expires = soon
		}
	}
	next.expires = expires
	if good && cur.sum == sum && sum != ([sha256.Size]byte{}) {
		next.in, next.gen = cur.in, max(cur.gen, gen)
		for key, b := range cur.views {
			if !strings.HasSuffix(key, heldKey) {
				next.views[key] = b
			}
		}
	}
	s.cur = next
	return next, nil
}

// rereadExceptions brings the current inputs up to exception write gen.
func (s *Server) rereadExceptions(gen uint64) (any, error) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur.gen >= gen || s.Exceptions == nil {
		return cur, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	now := s.Now()
	exceptions, err := s.Exceptions.list(ctx, now)
	if err != nil {
		s.Logf("view: reread exceptions: %v", err)
		return nil, &readError{what: "the exceptions", err: err, db: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// a read may have finished meanwhile: the exceptions apply to it as well
	if cur = s.cur; cur.gen >= gen {
		return cur, nil
	}
	next := *cur
	next.in.Exceptions, next.in.At, next.gen = exceptions, now.UTC(), gen
	next.sum, next.views = digest(next.in), map[string]body{}
	s.cur = &next
	return s.cur, nil
}

// digest identifies what the views of in derive from: all of it but the
// times it was read and its RBAC checked, with only the exceptions in force
// then. Zero means it could not be taken.
func digest(in Inputs) [sha256.Size]byte {
	in.Exceptions = rbac.ActiveExceptions(in.Exceptions, in.At)
	in.At, in.CheckedAt, in.Age = time.Time{}, time.Time{}, 0
	if in.Dates != nil {
		dates := *in.Dates
		dates.CheckedAt = time.Time{}
		in.Dates = &dates
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(in); err != nil {
		return [sha256.Size]byte{}
	}
	return [sha256.Size]byte(h.Sum(nil))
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

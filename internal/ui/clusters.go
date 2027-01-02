package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// Cluster is one entry of GET /api/v1/clusters.
type Cluster struct {
	Name string `json:"name"`
	UID  string `json:"uid,omitempty"`
	// Start and End bound the audit log read so far.
	Start time.Time `json:"start,omitzero"`
	End   time.Time `json:"end,omitzero"`
	// Sources are where the log came from, WithoutPaths.
	Sources []string `json:"sources"`
	// RBACCheckedAt is when RBAC was last read from the cluster's API. It and
	// the ages, in whole seconds, are left out when they are not known.
	RBACCheckedAt time.Time `json:"rbacCheckedAt,omitzero"`
	RBACAge       *int64    `json:"rbacAge,omitempty"`
	AuditLag      *int64    `json:"auditLag,omitempty"`
	// StoppedAt is the last sign of life of a cluster that has stopped
	// reporting. It is set only on a held cluster.
	StoppedAt time.Time `json:"stoppedAt,omitzero"`
	// Held is set when the cluster's views propose nothing, or it has none.
	Held *Held `json:"held,omitempty"`
	// Summary counts the cluster's default view. A UI of every cluster fills
	// it in the background; without stored RBAC a cluster never has one.
	Summary *Summary `json:"summary,omitempty"`
	// NoView says why a cluster with stored RBAC has nothing to count.
	NoView string `json:"noView,omitempty"`
}

type clusterList struct {
	Clusters []Cluster `json:"clusters"`
	// All is set when the UI serves every cluster of its database.
	All bool `json:"all"`
	// Counting is set while a summary is missing or out of date: ask again soon.
	Counting bool `json:"counting,omitempty"`
}

// stoppedAfter is the least time without a sign of life after which a cluster
// has stopped reporting, however short MaxRBACAge is: a collector that
// restarts, or a quiet log, is no stopped one.
const stoppedAfter = time.Hour

// stoppedAt is when a cluster that has stopped reporting last did, else zero.
// A sign of life is either half of what a collector stores: the end of the
// audit log it read, or the time it last read RBAC from the API. A cluster
// has stopped once the later of the two is MaxRBACAge old and at least
// stoppedAfter, by the database's clock. One half that moves means a broken
// half, not a stopped collector, and that cluster is held only. So is one
// whose RBAC has no known age.
func (c *Config) stoppedAt(i store.ClusterInfo) time.Time {
	if i.RBACCheckedAt.IsZero() || i.RBACAge < 0 || c.MaxRBACAge <= 0 {
		return time.Time{}
	}
	last := i.RBACCheckedAt
	if i.End.After(last) {
		last = i.End
	}
	if i.RBACAge-last.Sub(i.RBACCheckedAt) < max(c.MaxRBACAge, stoppedAfter) {
		return time.Time{}
	}
	return last.UTC()
}

// WithoutPaths is the sources of a log as a client may read them: a file by
// its name alone, since its path is of the collector's host.
func WithoutPaths(sources []string) []string {
	out := make([]string, len(sources))
	for i, source := range sources {
		if file, ok := strings.CutPrefix(source, "file:"); ok {
			source = "file:" + path.Base(file)
		}
		out[i] = source
	}
	return out
}

// WindowWithoutPaths is w as a client may read it: its sources WithoutPaths,
// and its gaps without the directories of those files, which the error of a
// failed read names.
func WindowWithoutPaths(w rbac.Window) rbac.Window {
	var dirs []string
	for _, source := range w.Sources {
		if file, ok := strings.CutPrefix(source, "file:"); ok {
			if dir := path.Dir(file); dir != "/" && dir != "." {
				dirs = append(dirs, dir+"/")
			}
		}
	}
	// A directory comes before the one it lies in, which is part of its path.
	slices.SortFunc(dirs, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	w.Sources, w.Gaps = WithoutPaths(w.Sources), slices.Clone(w.Gaps)
	for i := range w.Gaps {
		for _, dir := range dirs {
			w.Gaps[i].Msg = strings.ReplaceAll(w.Gaps[i].Msg, dir, "")
		}
	}
	return w
}

func (c *Config) listing(i store.ClusterInfo, held *Held) Cluster {
	out := Cluster{Name: i.Name, UID: i.UID, Start: i.Start, End: i.End, Sources: WithoutPaths(i.Sources), Held: held, StoppedAt: c.stoppedAt(i)}
	if i.RBACCheckedAt.IsZero() {
		return out
	}
	out.RBACCheckedAt = i.RBACCheckedAt.UTC()
	if i.RBACAge >= 0 {
		out.RBACAge = new(int64(i.RBACAge / time.Second))
	}
	if !i.End.IsZero() {
		out.AuditLag = new(int64(i.AuditLag / time.Second))
	}
	return out
}

// serveCluster answers GET /api/v1/clusters with the one cluster.
func (s *Server) serveCluster(w http.ResponseWriter, r *http.Request) {
	cur, err := s.inputs(r.Context())
	if err != nil {
		readFailure(w, err)
		return
	}
	now, win := s.Now(), cur.in.Window
	i := store.ClusterInfo{Name: s.Cluster, UID: win.ClusterUID, Start: win.Start, End: win.End, Sources: win.Sources}
	var held *Held
	// RBAC is read only once a request was counted, and a file has no age.
	if win.EventsCounted > 0 && s.MaxRBACAge > 0 {
		i.RBACCheckedAt, i.RBACAge = cur.readAt, now.Sub(cur.since)
		if !win.End.IsZero() {
			i.AuditLag = max(0, cur.readAt.Sub(win.End))
		}
		held = s.held(cur, now)
	}
	writeJSON(w, http.StatusOK, clusterList{Clusters: []Cluster{s.listing(i, held)}})
}

// Fleet serves every cluster of one database, each by the RBAC its collector
// stored there: no cluster's API is asked. A request names its cluster with
// ?cluster=.
type Fleet struct {
	Config
	DB string
	// PasswordFile holds a Postgres database's password.
	PasswordFile string
	// InMemory is how many clusters keep their inputs and views. One more
	// drops the cluster asked for least recently, whose next request reads
	// it again.
	InMemory int

	mu sync.Mutex
	// open are the clusters in memory, the most recently asked for last.
	open []openCluster
	// exceptions outlive their cluster's place in memory, so a write that
	// ends after its cluster was dropped still reaches the one read since.
	exceptions map[string]*Exceptions
	// counts are the clusters' summaries, which outlive their place in memory
	// too. counting is set while they are brought up to date; bg tracks it.
	counts   map[string]counted
	counting bool
	bg       sync.WaitGroup
}

type openCluster struct {
	*Server
	api http.Handler
}

// Handler serves the page, with its cluster switcher, and the API.
func (f *Fleet) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/clusters", f.serveClusters)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("cluster")
		if name == "" {
			jsonError(w, http.StatusBadRequest, "cluster is required: GET /api/v1/clusters lists them")
			return
		}
		api, err := f.cluster(r.Context(), name)
		switch {
		case err != nil:
			readFailure(w, err)
		case api == nil:
			jsonError(w, http.StatusNotFound, fmt.Sprintf("no cluster %q in this database", name))
		default:
			api.ServeHTTP(w, r)
		}
	})
	return f.handler(mux, true)
}

// cluster returns what answers for the cluster called name, or nil when the
// database has none. Only a cluster it has takes a place in memory.
func (f *Fleet) cluster(ctx context.Context, name string) (http.Handler, error) {
	if api := f.reopen(name, false); api != nil {
		return api, nil
	}
	infos, err := f.infos(ctx)
	if err != nil || !slices.ContainsFunc(infos, func(i store.ClusterInfo) bool { return i.Name == name }) {
		return nil, err
	}
	return f.reopen(name, true), nil
}

// reopen marks the cluster as the last asked for. One that is not in memory
// is given a place there if add is set, or nil is returned.
func (f *Fleet) reopen(name string, add bool) http.Handler {
	f.mu.Lock()
	defer f.mu.Unlock()
	if at := slices.IndexFunc(f.open, func(c openCluster) bool { return c.Cluster == name }); at >= 0 {
		c := f.open[at]
		f.open = append(slices.Delete(f.open, at, at+1), c)
		return c.api
	}
	if !add {
		return nil
	}
	s := f.server(name)
	if len(f.open) >= f.InMemory {
		f.open = slices.Delete(f.open, 0, 1)
	}
	f.open = append(f.open, openCluster{Server: s, api: s.api()})
	return f.open[len(f.open)-1].api
}

// server makes what answers for a cluster, with nothing read yet. f.mu is held.
func (f *Fleet) server(name string) *Server {
	x := f.exceptions[name]
	if x == nil {
		x = &Exceptions{DB: f.DB, Cluster: name, PasswordFile: f.PasswordFile}
		if f.exceptions == nil {
			f.exceptions = map[string]*Exceptions{}
		}
		f.exceptions[name] = x
	}
	s := &Server{Config: f.Config, Cluster: name, Exceptions: x,
		Fetch: func(ctx context.Context) (Inputs, error) { return f.fetch(ctx, name) }}
	s.Logf = func(format string, args ...any) { f.Logf("cluster %q: "+format, append([]any{name}, args...)...) }
	return s
}

// serveClusters answers GET /api/v1/clusters with every cluster. With
// ?summaries=false it leaves the summaries out and counts none, which takes a
// view of each cluster: the switcher needs only the names and the ages.
func (f *Fleet) serveClusters(w http.ResponseWriter, r *http.Request) {
	infos, err := f.infos(r.Context())
	if err != nil {
		readFailure(w, err)
		return
	}
	now := f.Now()
	out := clusterList{Clusters: make([]Cluster, len(infos)), All: true}
	for n, i := range infos {
		held := &Held{WindowEnd: i.End, Reasons: []string{"There is no view: " + noStoredRBAC}}
		if !i.RBACCheckedAt.IsZero() {
			cur := &inputs{in: Inputs{Window: rbac.Window{End: i.End}, At: now, CheckedAt: i.RBACCheckedAt, Age: i.RBACAge}}
			cur.date(now)
			held = f.held(cur, now)
		}
		out.Clusters[n] = f.listing(i, held)
	}
	if r.URL.Query().Get("summaries") != "false" {
		out.Counting = f.addSummaries(out.Clusters, now)
	}
	writeJSON(w, http.StatusOK, out)
}

// noStoredRBAC says why a cluster has no view.
const noStoredRBAC = "its collector has stored no RBAC; run it with --publish-snapshot"

// infos lists the clusters, none while the collector has yet to create the
// database or its schema.
func (f *Fleet) infos(ctx context.Context) ([]store.ClusterInfo, error) {
	st, err := store.OpenReadOnly(f.DB, store.PasswordFile(f.PasswordFile))
	if err == nil {
		defer st.Close()
		var infos []store.ClusterInfo
		if infos, err = st.ClusterInfos(ctx); err == nil {
			return infos, nil
		}
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, store.ErrNoSchema) {
		return nil, nil
	}
	return nil, dbError(f.DB, err)
}

// openReader opens the database fetch reads. A variable, so a test can write
// to the store between the reads.
var openReader = store.OpenReadOnly

// fetch reads a cluster's inputs, its RBAC as its collector stored it. The
// cluster's views and its summary both come from it.
func (f *Fleet) fetch(ctx context.Context, cluster string) (Inputs, error) {
	in := Inputs{Cluster: cluster, At: f.Now().UTC()}
	st, err := openReader(f.DB, store.PasswordFile(f.PasswordFile))
	if err != nil {
		return Inputs{}, dbError(f.DB, err)
	}
	defer st.Close()
	var stored store.StoredSnapshot
	d, err := store.UsageAfter(ctx, st, cluster, func(ctx context.Context) (store.CurrentRBAC, error) {
		var found bool
		var err error
		if stored, found, err = st.Snapshot(ctx, cluster); err == nil && !found {
			err = &readError{what: "the cluster's RBAC", err: errors.New(noStoredRBAC)}
		}
		return store.CurrentRBAC{Snapshot: stored.RBAC, CheckedAt: stored.CheckedAt}, err
	})
	if err != nil {
		return Inputs{}, dbError(f.DB, err)
	}
	in.Usage, in.Window, in.Dates = d.Usage, d.Window, d.Dates
	if in.Window.EventsCounted == 0 {
		return in, nil
	}
	if in.Exceptions, err = st.Exceptions(ctx, cluster); err != nil {
		return Inputs{}, dbError(f.DB, err)
	}
	in.Snapshot, in.Workloads = stored.RBAC, stored.Workloads
	in.CheckedAt, in.Age = stored.CheckedAt, stored.Age
	return in, nil
}

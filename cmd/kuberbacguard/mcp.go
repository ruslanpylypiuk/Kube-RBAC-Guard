package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/mcpserver"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/ui"
)

const mcpHelp = `
An MCP client, such as Claude Desktop, Claude Code or Cursor, starts this command
and speaks the Model Context Protocol with it over stdin and stdout.

The client sees what the tools answer: the names of your clusters, users,
ServiceAccounts, roles and bindings, what each may do, and what each did and when.
Most clients send that to a model provider. The database's password and address and
your kubeconfig's credentials are never in an answer. See docs/mcp.md.
`

const (
	// mcpKeep is how long answers share one read of a cluster.
	mcpKeep = time.Minute
	// mcpReadTimeout ends a read of a cluster that hangs.
	mcpReadTimeout = 2 * time.Minute
)

func runMCP(ctx context.Context, args []string) error {
	srv, err := newMCP(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(mcpHelp)
	}
	if err != nil {
		return err
	}
	// Stdout is the protocol: anything else that prints there would break it.
	out := os.Stdout
	os.Stdout = os.Stderr
	log.Print("mcp: waiting for a client on stdin")
	err = srv.Run(ctx, &mcp.IOTransport{Reader: os.Stdin, Writer: out})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// newMCP returns the server that args ask for.
func newMCP(args []string) (*mcp.Server, error) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	in := inputFlags(fs)
	all := fs.Bool("all-clusters", false, "answer for every cluster in the database, each by the RBAC its collector stored with --publish-snapshot; no Kubernetes API is asked")
	idle := fs.Duration("idle", 0, "count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window)")
	includeSystem := fs.Bool("include-system", false, "show control-plane subjects that are hidden by default")
	allowWrites := fs.Bool("allow-writes", false, "let the client add and remove exceptions; it can otherwise only read")
	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	err := checkAllClusters(*all, set)
	switch {
	case err != nil:
	case *all && set["rbac"] && *in.rbac != "stored":
		err = fmt.Errorf("--rbac %s does not apply to --all-clusters, which reads the stored RBAC", *in.rbac)
	case *idle < 0:
		err = errors.New("--idle must not be negative")
	default:
		if *all {
			in.all, *in.rbac = true, "stored"
		}
		err = in.check()
	}
	if err != nil {
		return nil, usageError{"mcp", err}
	}
	src := &mcpSource{in: in, includeSystem: *includeSystem, idle: *idle}
	cfg := mcpserver.Config{Source: src, Version: buildVersion(), Public: src.public, Logf: log.Printf}
	if !*all {
		cfg.Cluster = *in.cluster
	}
	if *allowWrites {
		cfg.Writer = src
	}
	return mcpserver.New(cfg), nil
}

// mcpSource answers with what report and generate would write for the same
// flags. Answers within mcpKeep share one read of a cluster: a client asks
// several questions in a row, and the pages of one list must agree.
type mcpSource struct {
	in            inputs
	includeSystem bool
	idle          time.Duration

	// mu is held during a read, so calls at once wait for one read.
	mu   sync.Mutex
	last *mcpRead
}

type mcpRead struct {
	cluster string
	at      time.Time
	loaded
	mcpserver.Analysis
}

// fresh compares wall clocks. The monotonic one stops while a laptop
// sleeps, which would keep yesterday's RBAC fresh.
func (r *mcpRead) fresh() bool {
	age := now().Round(0).Sub(r.at)
	return age >= 0 && age < mcpKeep
}

func (s *mcpSource) of(cluster string) inputs {
	in := s.in
	in.cluster = &cluster
	return in
}

func (s *mcpSource) read(ctx context.Context, cluster string) (*mcpRead, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last != nil && s.last.cluster == cluster && s.last.fresh() {
		return s.last, nil
	}
	s.last = nil // so that two clusters are never in memory at once
	ctx, cancel := context.WithTimeout(ctx, mcpReadTimeout)
	defer cancel()
	r := &mcpRead{cluster: cluster, at: now().Round(0)}
	var err error
	if r.loaded, err = s.of(cluster).load(ctx, "cannot answer"); err != nil {
		return nil, err
	}
	whole := r.window
	r.idle = s.idle
	r.usage, r.older, r.window = analyze.Recent(r.usage, r.window, s.idle)
	r.Result, r.Report = r.report(s.includeSystem)
	if len(r.older) > 0 {
		r.Earlier = analyze.Analyze(r.snap, r.older, whole, analyze.Options{IncludeSystem: s.includeSystem, Dates: r.dates}).Findings
	}
	s.last = r
	return r, nil
}

func (s *mcpSource) Analysis(ctx context.Context, cluster string) (mcpserver.Analysis, error) {
	r, err := s.read(ctx, cluster)
	if err != nil {
		return mcpserver.Analysis{}, err
	}
	return r.Analysis, nil
}

func (s *mcpSource) Plan(ctx context.Context, cluster string, id rbac.Subject) (mcpserver.Plan, error) {
	r, err := s.read(ctx, cluster)
	if err != nil {
		return mcpserver.Plan{}, err
	}
	p, err := r.plan(id)
	if err != nil {
		return mcpserver.Plan{}, err
	}
	var yaml bytes.Buffer
	err = report.WritePlansYAML(&yaml, report.BuildPlans(r.window, []rbac.Plan{p}, defaultPlanFile))
	return mcpserver.Plan{Analysis: r.Analysis, Plan: p, YAML: yaml.String()}, err
}

func (s *mcpSource) open() (store.Reader, error) {
	return store.OpenReadOnly(*s.in.db, store.PasswordFile(*s.in.dbPasswordFile))
}

func (s *mcpSource) Clusters(ctx context.Context) ([]mcpserver.Cluster, error) {
	st, err := s.open()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	infos, err := st.ClusterInfos(ctx)
	if err != nil {
		return nil, err
	}
	var out []mcpserver.Cluster
	for _, i := range infos {
		if s.in.all || i.Name == *s.in.cluster {
			out = append(out, s.of(i.Name).describe(i))
		}
	}
	if len(out) == 0 && !s.in.all {
		return nil, s.in.noEvents(ctx, st)
	}
	return out, nil
}

// describe says how old what the store holds of a cluster is, and why load
// would hold or refuse its report.
func (in inputs) describe(i store.ClusterInfo) mcpserver.Cluster {
	c := mcpserver.Cluster{Name: i.Name, UID: i.UID, Start: i.Start, End: i.End, Sources: i.Sources, RBAC: *in.rbac}
	if i.End.IsZero() {
		c.Held = append(c.Held, "no events recorded yet")
	}
	var readAt time.Time
	switch {
	case *in.snapshotFile != "":
		c.RBAC = "file"
	case *in.rbac == "stored":
		readAt = i.RBACCheckedAt
		if err := in.checkStored(!readAt.IsZero(), readAt, i.RBACAge); err != nil {
			c.Held = append(c.Held, in.hideDB(err.Error()))
		}
		if !readAt.IsZero() {
			c.RBACCheckedAt, c.RBACAgeSeconds = readAt.UTC(), new(int64(i.RBACAge/time.Second))
		}
	default:
		readAt = now()
	}
	if !readAt.IsZero() && !i.End.IsZero() {
		c.AuditLagSeconds = new(int64(max(0, readAt.Sub(i.End)) / time.Second))
	}
	if why := report.AuditLag(rbac.Window{End: i.End}, readAt, *in.maxAuditLag); why != "" {
		c.Held = append(c.Held, why)
	}
	return c
}

func (s *mcpSource) Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error) {
	st, err := s.open()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	all, err := st.Exceptions(ctx, cluster)
	return rbac.ActiveExceptions(all, now()), err
}

// write runs fn on the exceptions and drops the read made before it.
func (s *mcpSource) write(fn func(store.ExceptionWriter) error) error {
	w, err := store.OpenExceptionWriter(*s.in.db, store.PasswordFile(*s.in.dbPasswordFile))
	if err != nil {
		return err
	}
	defer w.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = nil
	return fn(w)
}

func (s *mcpSource) Add(ctx context.Context, cluster string, x mcpserver.NewException) (rbac.Exception, error) {
	at := now().UTC()
	e, err := ui.ExceptionRequest{Target: x.Target, Duration: x.Duration, Reason: x.Reason}.Exception(at)
	if err != nil {
		return e, err
	}
	e.ID, e.Cluster, e.CreatedBy, e.CreatedAt = rand.Text(), cluster, x.By, at
	return e, s.write(func(w store.ExceptionWriter) error { return w.Put(ctx, e) })
}

func (s *mcpSource) Remove(ctx context.Context, cluster, id string) (found bool, err error) {
	err = s.write(func(w store.ExceptionWriter) error {
		missing, err := w.Delete(ctx, cluster, id)
		found = err == nil && len(missing) == 0
		return err
	})
	return found, err
}

// public is what the client may read of err. The database's URL and any
// address that the network names stay in the log.
func (s *mcpSource) public(err error) string {
	msg := err.Error()
	if failed, ok := errors.AsType[net.Error](err); ok {
		msg = strings.ReplaceAll(msg, failed.Error(), "the connection failed; the log of kuberbacguard mcp, on its stderr, says how")
	}
	return s.in.hideDB(msg)
}

func (in inputs) hideDB(msg string) string {
	if !store.IsPostgres(*in.db) {
		return msg
	}
	return strings.ReplaceAll(msg, *in.db, "the database")
}

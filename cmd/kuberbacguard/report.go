package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// now is the clock report and generate read exceptions' expiry against,
// and the time they read RBAC at; tests replace it.
var now = time.Now

// loadSnapshot reads RBAC from the API, and listWorkloads the workloads;
// tests replace them.
var (
	loadSnapshot  = kube.LoadSnapshot
	listWorkloads = kube.ListWorkloads
)

func runReport(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	in := inputFlags(fs)
	format := fs.String("format", "markdown", "output format: json or markdown")
	out := fs.String("out", "", "output file (default stdout)")
	includeSystem := fs.Bool("include-system", false, "report control-plane subjects that are hidden by default")
	failOn := fs.String("fail-on", "", "exit with 1 when Remove first lists a never-used permission rated critical, high or medium, or worse, and with 2 when there is no answer (default: never)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	level, err := parseLevel(*failOn)
	if err != nil {
		return usageError{"report", err}
	}
	if *format != "json" && *format != "markdown" {
		return fmt.Errorf("report: --format must be json or markdown")
	}
	gate := func(err error) error {
		if err != nil && level > 0 {
			return noAnswer{err}
		}
		return err
	}
	l, err := in.load(ctx, "report")
	if err != nil {
		return gate(err)
	}
	res, r := l.report(*includeSystem)

	err = writeOutput(*out, stdout, func(w io.Writer) error {
		if *format == "json" {
			return report.WriteJSON(w, r)
		}
		return report.WriteMarkdown(w, r)
	})
	if err != nil || level == 0 {
		return gate(err)
	}
	return failReport(res, level)
}

// failReport says whether a never-used permission of level or worse fails
// the report, or why the report cannot tell.
func failReport(res analyze.Result, level rbac.RiskLevel) error {
	why := slices.Concat(res.Held, analyze.Unvouched(res.Window, res.Idle))
	if s := report.Uncredited(res.Window); s != "" {
		why = append(why, s)
	}
	if res.Untracked {
		why = append(why, "the RBAC snapshot has no managedFields, so nothing reads Unused: write it with "+rbac.SnapshotCommand)
	}
	if len(why) > 0 {
		return noAnswer{fmt.Errorf("report: --fail-on has no answer: %s", strings.Join(why, "; "))}
	}
	n := 0
	for _, row := range res.Risks.Remove {
		if row.Level >= level {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return fmt.Errorf("report: --fail-on %s: never-used permissions of that level or worse under Remove first: %d", strings.ToLower(level.String()), n)
}

// inputs are the flags that report, check, generate and mcp share: where they read
// the usage, the exceptions and the RBAC snapshot from, and how much of the
// window they judge by.
type inputs struct {
	fs                                                                       *flag.FlagSet
	db, dbPasswordFile, cluster, kubeconfig, kubeContext, snapshotFile, rbac *string
	auditPolicy                                                              *string
	ignoreExceptions                                                         *bool
	maxAuditLag, maxRBACAge, idle                                            *time.Duration
	// all is mcp's --all-clusters, which refuses --cluster and --rbac live, so
	// no error may suggest them beside it.
	all bool
}

func inputFlags(fs *flag.FlagSet) inputs {
	return inputs{
		fs:               fs,
		db:               fs.String("db", "kuberbacguard.db", "database written by collect: a SQLite file, or a postgres://user@host/db URL without a password"),
		dbPasswordFile:   fs.String("db-password-file", "", "file holding the password of a postgres:// --db (default: PGPASSWORD)"),
		cluster:          fs.String("cluster", "default", "cluster name used by collect"),
		kubeconfig:       fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules)"),
		kubeContext:      fs.String("context", "", "kubeconfig context"),
		snapshotFile:     fs.String("snapshot-file", "", "read RBAC from this file ("+rbac.SnapshotCommand+") instead of the API"),
		auditPolicy:      fs.String("audit-policy-file", "", policyFlag),
		ignoreExceptions: fs.Bool("ignore-exceptions", false, "treat permissions that exceptions keep as Unused, as if no exception existed"),
		maxAuditLag: fs.Duration("max-audit-lag", 15*time.Minute,
			"propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it"),
		rbac: fs.String("rbac", "live", "where RBAC is read from: live (the API) or stored (--db, where collect --publish-snapshot keeps it, with no route to the cluster)"),
		maxRBACAge: fs.Duration("max-rbac-age", 15*time.Minute,
			"with --rbac stored: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock"),
		idle: fs.Duration("idle", 0, "count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window)"),
	}
}

// check refuses flags that contradict each other, so none is dropped
// without a word.
func (in inputs) check() error {
	var set []string
	in.fs.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
	misplaced := map[string][]string{"live": {"max-rbac-age"}, "stored": {"snapshot-file", "kubeconfig", "context"}}
	if slices.Contains(set, "rbac") { // --snapshot-file replaces the default only
		misplaced["live"] = append(misplaced["live"], "snapshot-file")
	}
	names, ok := misplaced[*in.rbac]
	if !ok {
		return errors.New("--rbac must be live or stored")
	}
	for _, n := range names {
		if slices.Contains(set, n) {
			return fmt.Errorf("--%s does not apply to --rbac %s", n, *in.rbac)
		}
	}
	if *in.maxAuditLag <= 0 {
		return errors.New("--max-audit-lag must be positive")
	}
	if *in.maxRBACAge <= 0 {
		return errors.New("--max-rbac-age must be positive")
	}
	if *in.idle < 0 {
		return errors.New("--idle must not be negative")
	}
	return nil
}

type loaded struct {
	snap       rbac.Snapshot
	usage      []rbac.Usage
	window     rbac.Window
	exceptions []rbac.Exception
	// dates are since when snap grants what it grants.
	dates *rbac.History
	// workloads were read with snap, or not at all.
	workloads rbac.Workloads
	// hold says why nothing may be proposed: the log ends too long before
	// RBAC was read.
	hold []string
	// fromFile is set when RBAC came from --snapshot-file.
	fromFile bool
	// idle is --idle. usage and window are narrowed to it, older is the
	// usage before it, and whole is the window as stored.
	idle  time.Duration
	older []rbac.Usage
	whole rbac.Window
}

func (l loaded) options() analyze.Options {
	return analyze.Options{Exceptions: l.exceptions, Idle: l.idle, Hold: l.hold, Dates: l.dates, Workloads: l.workloads}
}

// report analyzes what was loaded and arranges it as report writes it.
func (l loaded) report(includeSystem bool) (analyze.Result, report.Report) {
	opts := l.options()
	opts.IncludeSystem = includeSystem
	res := analyze.Analyze(l.snap, l.usage, l.window, opts)
	r := report.Build(res, now())
	if l.fromFile {
		report.FromFile(&r)
	}
	return res, r
}

// plan is the plan of one identity, or why there is none.
func (l loaded) plan(id rbac.Subject) (rbac.Plan, error) {
	p := analyze.Generate(l.snap, l.usage, l.window, l.options(), []rbac.Subject{id})[0]
	if p.Skipped != "" {
		return p, fmt.Errorf("%s: no plan: %s", p.Subject, p.Skipped)
	}
	return p, nil
}

// load reads the RBAC snapshot from the file, the API or the database, and
// the usage, the RBAC's history and the exceptions in force from the database;
// cmd prefixes its errors.
func (in inputs) load(ctx context.Context, cmd string) (loaded, error) {
	var l loaded
	if err := in.check(); err != nil {
		return l, usageError{cmd, err}
	}
	given, err := readPolicy(*in.auditPolicy)
	if err != nil {
		return l, fmt.Errorf("%s: %w", cmd, err)
	}
	st, err := store.OpenReadOnly(*in.db, store.PasswordFile(*in.dbPasswordFile))
	if err != nil {
		return l, fmt.Errorf("%s: %w", cmd, err)
	}
	defer st.Close()
	var readAt time.Time
	d, err := store.UsageAfter(ctx, st, *in.cluster, func(ctx context.Context) (r store.CurrentRBAC, err error) {
		r, l.workloads, readAt, err = in.readRBAC(ctx, st)
		l.snap, l.fromFile = r.Snapshot, r.FromFile
		return r, err
	})
	l.usage, l.window, l.dates = d.Usage, d.Window, d.Dates
	l.window.AuditPolicies = append(l.window.AuditPolicies, given...)
	if err != nil {
		return l, fmt.Errorf("%s: %w", cmd, err)
	}
	if l.window.EventsSeen == 0 {
		return l, fmt.Errorf("%s: %w", cmd, in.noEvents(ctx, st))
	}
	if why := report.NothingCounted(l.window); why != "" {
		return l, fmt.Errorf("%s: cluster %q in %s: %s", cmd, *in.cluster, *in.db, why)
	}
	if !*in.ignoreExceptions {
		all, err := st.Exceptions(ctx, *in.cluster)
		if err != nil {
			return l, fmt.Errorf("%s: read exceptions: %w", cmd, err)
		}
		l.exceptions = rbac.ActiveExceptions(all, now())
	}
	if why := report.AuditLag(l.window, readAt, *in.maxAuditLag); why != "" {
		l.hold = []string{why}
	}
	l.idle, l.whole = *in.idle, l.window
	l.usage, l.older, l.window = analyze.Recent(l.usage, l.window, l.idle)
	return l, nil
}

// readRBAC returns the RBAC snapshot, the workloads read with it, and when it
// was read from the API. That is zero for a file, which has no such time: the
// report says so instead.
func (in inputs) readRBAC(ctx context.Context, st store.Reader) (r store.CurrentRBAC, workloads rbac.Workloads, readAt time.Time, err error) {
	switch {
	case *in.snapshotFile != "":
		r.FromFile = true
		r.Snapshot, err = kube.ReadSnapshotFile(*in.snapshotFile)
	case *in.rbac == "stored":
		var s store.StoredSnapshot
		s, err = in.storedRBAC(ctx, st)
		r.Snapshot, r.CheckedAt, workloads, readAt = s.RBAC, s.CheckedAt, s.Workloads, s.CheckedAt
	default:
		cs, cerr := kube.Client(*in.kubeconfig, *in.kubeContext)
		if cerr != nil {
			return r, workloads, readAt, fmt.Errorf("no Kubernetes API to read RBAC from (%w); pass --snapshot-file to read it from a file", cerr)
		}
		r.Snapshot, workloads, err = readCluster(ctx, cs)
		readAt = now()
	}
	if err != nil {
		err = fmt.Errorf("read RBAC snapshot: %w", err)
	}
	return r, workloads, readAt, err
}

// readCluster reads the RBAC and the workloads from the API at once. The
// verdicts can do without the workloads, and then say so.
func readCluster(ctx context.Context, cs kubernetes.Interface) (rbac.Snapshot, rbac.Workloads, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workloads rbac.Workloads
	var werr error
	var wg sync.WaitGroup
	wg.Go(func() { workloads, werr = listWorkloads(ctx, cs) })
	snap, err := loadSnapshot(ctx, cs)
	if err != nil {
		cancel()
	}
	wg.Wait()
	if err == nil && werr != nil {
		log.Printf("verdicts without workloads: %v", werr)
	}
	return snap, workloads, err
}

// storedRBAC returns the RBAC the cluster's collector stored, with when it was
// last read from the API. It refuses one older than --max-rbac-age, since
// the grants may have changed. The database says how old it is, so this
// machine's clock does not matter.
func (in inputs) storedRBAC(ctx context.Context, st store.Reader) (store.StoredSnapshot, error) {
	s, found, err := st.Snapshot(ctx, *in.cluster)
	if err == nil {
		err = in.checkStored(found, s.CheckedAt, s.Age)
	}
	return s, err
}

// checkStored says why stored RBAC last read from the API at checkedAt, age
// ago, gives no report.
func (in inputs) checkStored(found bool, checkedAt time.Time, age time.Duration) error {
	switch {
	case !found:
		or := "pass --rbac live"
		if in.all {
			or = fmt.Sprintf("start mcp with --cluster %q in place of --all-clusters to read RBAC from its API", *in.cluster)
		}
		return fmt.Errorf("%s holds no stored RBAC of cluster %q: run its collector with --publish-snapshot, or %s", *in.db, *in.cluster, or)
	case age < 0:
		return fmt.Errorf("the stored RBAC of cluster %q is dated %s, after the database's own time, so its age is not known: the collector dates it again at its next refresh",
			*in.cluster, report.Stamp(checkedAt))
	case age > *in.maxRBACAge:
		return fmt.Errorf("the stored RBAC of cluster %q was last read from the API at %s, %s ago, so the grants may have changed: "+
			"check that its collector runs with --publish-snapshot and reaches the API, or pass --max-rbac-age %dh to accept that",
			*in.cluster, report.Stamp(checkedAt), analyze.Short(age), age/time.Hour+1)
	}
	return nil
}

// writeOutput runs write on the file at path, or on stdout when path is
// empty. A file that fails to close may be cut short, so that fails too.
func writeOutput(path string, stdout io.Writer, write func(io.Writer) error) error {
	if path == "" {
		return write(stdout)
	}
	f, err := os.Create(path) //nolint:gosec // G304: the path is an operator-supplied flag
	if err != nil {
		return err
	}
	return errors.Join(write(f), f.Close())
}

func (in inputs) noEvents(ctx context.Context, st store.Reader) error {
	others := ""
	if !in.all {
		others = otherClusters(ctx, st, *in.cluster)
	}
	return fmt.Errorf("no events recorded for cluster %q in %s%s", *in.cluster, *in.db, others)
}

// otherClusters names the clusters the database has events for, when the
// one asked for is not among them.
func otherClusters(ctx context.Context, st store.Reader, cluster string) string {
	all, err := st.Clusters(ctx)
	if err != nil || len(all) == 0 || slices.Contains(all, cluster) {
		return ""
	}
	return "; it has clusters " + strings.Join(all, ", ") + " (pass --cluster)"
}

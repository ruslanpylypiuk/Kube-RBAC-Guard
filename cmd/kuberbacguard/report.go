package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// now is the clock report and generate read exceptions' expiry against,
// and the time they read RBAC at; tests replace it.
var now = time.Now

// loadSnapshot reads RBAC from the API; tests replace it.
var loadSnapshot = kube.LoadSnapshot

func runReport(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	in := inputFlags(fs)
	format := fs.String("format", "markdown", "output format: json or markdown")
	out := fs.String("out", "", "output file (default stdout)")
	includeSystem := fs.Bool("include-system", false, "report control-plane subjects that are hidden by default")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *format != "json" && *format != "markdown" {
		return fmt.Errorf("report: --format must be json or markdown")
	}
	l, err := in.load(ctx, "report")
	if err != nil {
		return err
	}
	res := analyze.Analyze(l.snap, l.usage, l.window, analyze.Options{IncludeSystem: *includeSystem, Exceptions: l.exceptions, Hold: l.hold})
	r := report.Build(res, now())
	if *in.snapshotFile != "" {
		report.FromFile(&r)
	}

	return writeOutput(*out, stdout, func(w io.Writer) error {
		if *format == "json" {
			return report.WriteJSON(w, r)
		}
		return report.WriteMarkdown(w, r)
	})
}

// inputs are the flags that say where report and generate read the usage,
// the exceptions and the RBAC snapshot from.
type inputs struct {
	fs                                                                       *flag.FlagSet
	db, dbPasswordFile, cluster, kubeconfig, kubeContext, snapshotFile, rbac *string
	ignoreExceptions                                                         *bool
	maxAuditLag, maxRBACAge                                                  *time.Duration
}

func inputFlags(fs *flag.FlagSet) inputs {
	return inputs{
		fs:               fs,
		db:               fs.String("db", "kuberbacguard.db", "database written by collect: a SQLite file, or a postgres://user@host/db URL without a password"),
		dbPasswordFile:   fs.String("db-password-file", "", "file holding the password of a postgres:// --db (default: PGPASSWORD)"),
		cluster:          fs.String("cluster", "default", "cluster name used by collect"),
		kubeconfig:       fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules)"),
		kubeContext:      fs.String("context", "", "kubeconfig context"),
		snapshotFile:     fs.String("snapshot-file", "", "read RBAC from this file (kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml) instead of the API"),
		ignoreExceptions: fs.Bool("ignore-exceptions", false, "treat permissions that exceptions keep as Unused, as if no exception existed"),
		maxAuditLag: fs.Duration("max-audit-lag", 15*time.Minute,
			"propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it"),
		rbac: fs.String("rbac", "live", "where RBAC is read from: live (the API) or stored (--db, where collect --publish-snapshot keeps it, with no route to the cluster)"),
		maxRBACAge: fs.Duration("max-rbac-age", 15*time.Minute,
			"with --rbac stored: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock"),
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
	return nil
}

type loaded struct {
	snap       rbac.Snapshot
	usage      []rbac.Usage
	window     rbac.Window
	exceptions []rbac.Exception
	// hold says why nothing may be proposed: the log ends too long before
	// RBAC was read.
	hold []string
}

// load reads the usage and the exceptions in force from the database and
// the RBAC snapshot from the file, the API or the database; cmd prefixes its
// errors.
func (in inputs) load(ctx context.Context, cmd string) (loaded, error) {
	var l loaded
	if err := in.check(); err != nil {
		return l, usageError{cmd, err}
	}
	st, err := store.OpenReadOnly(*in.db, store.PasswordFile(*in.dbPasswordFile))
	if err != nil {
		return l, fmt.Errorf("%s: %w", cmd, err)
	}
	defer st.Close()
	l.usage, l.window, err = st.Usage(ctx, *in.cluster)
	if err != nil {
		return l, err
	}
	if l.window.EventsSeen == 0 {
		return l, fmt.Errorf("%s: no events recorded for cluster %q in %s%s", cmd, *in.cluster, *in.db, otherClusters(ctx, st, *in.cluster))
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

	var readAt time.Time // stays zero for a file, which has no time it was read at: the report says so instead
	switch {
	case *in.snapshotFile != "":
		l.snap, err = kube.ReadSnapshotFile(*in.snapshotFile)
	case *in.rbac == "stored":
		l.snap, readAt, err = in.storedRBAC(ctx, st)
	default:
		cs, cerr := kube.Client(*in.kubeconfig, *in.kubeContext)
		if cerr != nil {
			return l, fmt.Errorf("%s: no Kubernetes API to read RBAC from (%w); pass --snapshot-file to read it from a file", cmd, cerr)
		}
		l.snap, err = loadSnapshot(ctx, cs)
		readAt = now()
	}
	if err != nil {
		return l, fmt.Errorf("%s: read RBAC snapshot: %w", cmd, err)
	}
	if why := report.AuditLag(l.window, readAt, *in.maxAuditLag); why != "" {
		l.hold = []string{why}
	}
	return l, nil
}

// storedRBAC returns the RBAC the cluster's collector stored, and when it was
// last read from the API. It refuses one older than --max-rbac-age, since
// the grants may have changed. The database says how old it is, so this
// machine's clock does not matter.
func (in inputs) storedRBAC(ctx context.Context, st store.Reader) (rbac.Snapshot, time.Time, error) {
	s, found, err := st.Snapshot(ctx, *in.cluster)
	switch {
	case err != nil:
	case !found:
		err = fmt.Errorf("%s holds no stored RBAC of cluster %q: run its collector with --publish-snapshot, or pass --rbac live", *in.db, *in.cluster)
	case s.Age < 0:
		err = fmt.Errorf("the stored RBAC of cluster %q is dated %s, after the database's own time, so its age is not known: the collector dates it again at its next refresh",
			*in.cluster, report.Stamp(s.CheckedAt))
	case s.Age > *in.maxRBACAge:
		err = fmt.Errorf("the stored RBAC of cluster %q was last read from the API at %s, %s ago, so the grants may have changed: "+
			"check that its collector runs with --publish-snapshot and reaches the API, or pass --max-rbac-age %dh to accept that",
			*in.cluster, report.Stamp(s.CheckedAt), analyze.Short(s.Age), s.Age/time.Hour+1)
	}
	return s.RBAC, s.CheckedAt, err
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

// otherClusters names the clusters the database has events for, when the
// one asked for is not among them.
func otherClusters(ctx context.Context, st store.Reader, cluster string) string {
	all, err := st.Clusters(ctx)
	if err != nil || len(all) == 0 || slices.Contains(all, cluster) {
		return ""
	}
	return "; it has clusters " + strings.Join(all, ", ") + " (pass --cluster)"
}

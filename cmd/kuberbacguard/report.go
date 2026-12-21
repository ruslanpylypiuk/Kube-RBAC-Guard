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
	db, dbPasswordFile, cluster, kubeconfig, kubeContext, snapshotFile *string
	ignoreExceptions                                                   *bool
	maxAuditLag                                                        *time.Duration
}

func inputFlags(fs *flag.FlagSet) inputs {
	return inputs{
		db:               fs.String("db", "kuberbacguard.db", "database written by collect: a SQLite file, or a postgres://user@host/db URL without a password"),
		dbPasswordFile:   fs.String("db-password-file", "", "file holding the password of a postgres:// --db (default: PGPASSWORD)"),
		cluster:          fs.String("cluster", "default", "cluster name used by collect"),
		kubeconfig:       fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules)"),
		kubeContext:      fs.String("context", "", "kubeconfig context"),
		snapshotFile:     fs.String("snapshot-file", "", "read RBAC from this file (kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml) instead of the API"),
		ignoreExceptions: fs.Bool("ignore-exceptions", false, "treat permissions that exceptions keep as Unused, as if no exception existed"),
		maxAuditLag: fs.Duration("max-audit-lag", 15*time.Minute,
			"propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it"),
	}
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
// the RBAC snapshot from the file or the API; cmd prefixes its errors.
func (in inputs) load(ctx context.Context, cmd string) (loaded, error) {
	var l loaded
	if *in.maxAuditLag <= 0 {
		return l, usageError{cmd, errors.New("--max-audit-lag must be positive")}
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

	if *in.snapshotFile != "" {
		l.snap, err = kube.ReadSnapshotFile(*in.snapshotFile)
	} else {
		cs, cerr := kube.Client(*in.kubeconfig, *in.kubeContext)
		if cerr != nil {
			return l, fmt.Errorf("%s: no Kubernetes API to read RBAC from (%w); pass --snapshot-file to read it from a file", cmd, cerr)
		}
		l.snap, err = loadSnapshot(ctx, cs)
	}
	if err != nil {
		return l, fmt.Errorf("%s: read RBAC snapshot: %w", cmd, err)
	}
	// a file has no time it was read at: the report says so instead
	if why := report.AuditLag(l.window, now(), *in.maxAuditLag); *in.snapshotFile == "" && why != "" {
		l.hold = []string{why}
	}
	return l, nil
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

package main

import (
	"context"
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

// now is the clock report reads exceptions' expiry against; tests replace it.
var now = time.Now

func runReport(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	db := fs.String("db", "kuberbacguard.db", "SQLite database file written by collect")
	cluster := fs.String("cluster", "default", "cluster name used by collect")
	format := fs.String("format", "markdown", "output format: json or markdown")
	out := fs.String("out", "", "output file (default stdout)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	snapshotFile := fs.String("snapshot-file", "", "read RBAC from this file (kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml) instead of the API")
	includeSystem := fs.Bool("include-system", false, "report control-plane subjects that are hidden by default")
	ignoreExceptions := fs.Bool("ignore-exceptions", false, "report permissions that exceptions keep as Unused, as if no exception existed")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *format != "json" && *format != "markdown" {
		return fmt.Errorf("report: --format must be json or markdown")
	}
	st, err := store.OpenReadOnly(*db)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}
	defer st.Close()
	usage, window, err := st.Usage(ctx, *cluster)
	if err != nil {
		return err
	}
	if window.EventsSeen == 0 {
		return fmt.Errorf("report: no events recorded for cluster %q in %s%s", *cluster, *db, otherClusters(ctx, st, *cluster))
	}
	if why := report.NothingCounted(window); why != "" {
		return fmt.Errorf("report: cluster %q in %s: %s", *cluster, *db, why)
	}
	var exceptions []rbac.Exception
	if !*ignoreExceptions {
		all, err := st.Exceptions(ctx, *cluster)
		if err != nil {
			return fmt.Errorf("report: read exceptions: %w", err)
		}
		exceptions = rbac.ActiveExceptions(all, now())
	}

	var snap rbac.Snapshot
	if *snapshotFile != "" {
		snap, err = kube.ReadSnapshotFile(*snapshotFile)
	} else {
		cs, cerr := kube.Client(*kubeconfig, *kubeContext)
		if cerr != nil {
			return fmt.Errorf("report: no Kubernetes API to read RBAC from (%w); pass --snapshot-file to read it from a file", cerr)
		}
		snap, err = kube.LoadSnapshot(ctx, cs)
	}
	if err != nil {
		return fmt.Errorf("report: read RBAC snapshot: %w", err)
	}

	res := analyze.Analyze(snap, usage, window, analyze.Options{IncludeSystem: *includeSystem, Exceptions: exceptions})
	r := report.Build(res, now())

	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if *format == "json" {
		return report.WriteJSON(w, r)
	}
	return report.WriteMarkdown(w, r)
}

// otherClusters names the clusters the database has events for, when the
// one asked for is not among them.
func otherClusters(ctx context.Context, st *store.SQLite, cluster string) string {
	all, err := st.Clusters(ctx)
	if err != nil || len(all) == 0 || slices.Contains(all, cluster) {
		return ""
	}
	return "; it has clusters " + strings.Join(all, ", ") + " (pass --cluster)"
}

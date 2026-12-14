package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"path/filepath"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func runCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	db := fs.String("db", "kuberbacguard.db", "SQLite database file")
	cluster := fs.String("cluster", "default", "cluster name recorded with every access")
	auditLog := fs.String("audit-log", "", "path of the API server audit log (--audit-log-path)")
	follow := fs.Bool("follow", true, "keep reading as the log grows; false stops at the end of the log")
	start := fs.String("start", "beginning", "where to start without a saved cursor: beginning or end")
	flushEvery := fs.Duration("flush-interval", 10*time.Second, "how often counts and the cursor are saved")
	poll := fs.Duration("poll-interval", time.Second, "how often the log is checked for new lines")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	noSnapshot := fs.Bool("no-snapshot", false, "do not read RBAC; object names are not recorded and resourceNames grants report Unobservable")
	refresh := fs.Duration("snapshot-refresh", 5*time.Minute, "how often the RBAC snapshot is reread")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *auditLog == "" {
		return fmt.Errorf("collect: --audit-log is required")
	}
	path, err := filepath.Abs(*auditLog)
	if err != nil {
		return err
	}
	if *start != "beginning" && *start != "end" {
		return fmt.Errorf("collect: --start must be beginning or end")
	}

	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()

	cfg := collect.Config{
		Cluster:         *cluster,
		FlushInterval:   *flushEvery,
		SnapshotRefresh: *refresh,
		Logf:            log.Printf,
	}
	if !*noSnapshot {
		cs, err := kube.Client(*kubeconfig, *kubeContext)
		if err != nil {
			log.Printf("no Kubernetes client, object names are recorded only for known patterns: %v", err)
		} else {
			cfg.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) }
		}
	}
	src := &source.File{Path: path, Follow: *follow, StartAtEnd: *start == "end", PollInterval: *poll, Logf: log.Printf}
	cfg.SourceID = src.ID()
	c := collect.New(cfg, st)
	src.Gap = c.RecordGap
	log.Printf("collecting %s into %s for cluster %q", *auditLog, *db, *cluster)
	if err := c.Run(ctx, src); err != nil {
		return err
	}
	_, w, err := st.Usage(context.WithoutCancel(ctx), *cluster)
	if err != nil {
		return err
	}
	log.Printf("window %s to %s: %d events seen, %d counted, %d denied, %d malformed",
		w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339), w.EventsSeen, w.EventsCounted, w.EventsDenied, w.EventsMalformed)
	return nil
}

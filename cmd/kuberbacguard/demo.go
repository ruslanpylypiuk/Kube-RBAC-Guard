package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// demoFiles are a made-up cluster: its audit log, its RBAC and its workloads.
// hack/demo/audit.py writes the log. They are not in a testdata directory,
// which .dockerignore keeps out of the image's build.
//
//go:embed demo
var demoFiles embed.FS

// demoEnd is when the embedded audit log ends.
var demoEnd = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// demoTime matches every time in the embedded files.
var demoTime = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?Z`)

const demoCluster = "demo"

func runDemo(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	serve := fs.Bool("serve", false, "open the sample cluster in the web UI instead of printing its report")
	listen := fs.String("listen", "127.0.0.1:8080", "with --serve: loopback address for the web UI")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if !*serve && *listen != fs.Lookup("listen").DefValue {
		return usageError{"demo", errors.New("--listen needs --serve")}
	}
	dir, err := os.MkdirTemp("", "kuberbacguard-demo-")
	if err != nil {
		return fmt.Errorf("demo: %w", err)
	}
	defer os.RemoveAll(dir)
	db := filepath.Join(dir, "demo.db")
	if err := collectDemo(ctx, dir, db); err != nil {
		return fmt.Errorf("demo: %w", err)
	}
	if *serve {
		log.Printf("a sample cluster, not yours: open http://%s/#cluster=demo and stop with Ctrl-C, which deletes %s", *listen, dir)
		// The sample's RBAC is read once, so it must not grow too old.
		return runServe(ctx, []string{"--db", db, "--all-clusters", "--max-rbac-age", "87600h", "--listen", *listen, "--health-listen", ""})
	}
	if err := runReport(ctx, []string{"--db", db, "--cluster", demoCluster, "--rbac", "stored"}, stdout); err != nil {
		return err
	}
	log.Printf("this was a sample cluster, not yours; kuberbacguard demo --serve shows it in the web UI")
	return nil
}

// collectDemo records the sample cluster in db as collect --publish-snapshot
// records a real one, with its audit log in dir.
func collectDemo(ctx context.Context, dir, db string) error {
	shift := time.Now().UTC().Truncate(time.Second).Sub(demoEnd)
	auditLog, err := demoFile("audit.log", shift)
	if err != nil {
		return err
	}
	objects, err := demoFile("rbac.yaml", shift)
	if err != nil {
		return err
	}
	snap, err := kube.ParseSnapshot(objects)
	if err != nil {
		return err
	}
	list, err := demoFile("workloads.json", shift)
	if err != nil {
		return err
	}
	workloads := rbac.Workloads{Read: true}
	if err := json.Unmarshal(list, &workloads.Items); err != nil {
		return err
	}
	src := &source.File{Path: filepath.Join(dir, "audit.log")}
	if err := os.WriteFile(src.Path, auditLog, 0o600); err != nil {
		return err
	}
	st, err := store.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()
	return collect.New(collect.Config{
		Cluster: demoCluster, SourceID: src.ID(), Identity: kube.Identity,
		Snapshot:  func(context.Context) (rbac.Snapshot, error) { return snap, nil },
		Workloads: func(context.Context) (rbac.Workloads, error) { return workloads, nil },
	}, st).Run(ctx, src)
}

// demoFile returns an embedded file with every time in it moved by shift.
func demoFile(name string, shift time.Duration) ([]byte, error) {
	data, err := demoFiles.ReadFile("demo/" + name)
	if err != nil {
		return nil, err
	}
	return demoTime.ReplaceAllFunc(data, func(b []byte) []byte {
		layout := time.RFC3339
		if len(b) > len("2006-01-02T15:04:05Z") {
			layout = "2006-01-02T15:04:05.000000Z07:00"
		}
		at, err := time.Parse(layout, string(b))
		if err != nil {
			return b
		}
		return at.Add(shift).AppendFormat(nil, layout)
	}), nil
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func runCopy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("copy", flag.ContinueOnError)
	from := fs.String("from", "", "database to copy the cluster from: a SQLite file, or a postgres://user@host/db URL without a password")
	to := fs.String("to", "", "database to copy the cluster to, created as collect creates it; one that holds anything of the cluster is refused")
	cluster := fs.String("cluster", "default", "cluster name used by collect")
	fromPassword := fs.String("from-password-file", "", "file holding the password of a postgres:// --from (default: PGPASSWORD)")
	toPassword := fs.String("to-password-file", "", "file holding the password of a postgres:// --to (default: PGPASSWORD)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *from == "" || *to == "" {
		return usageError{"copy", errors.New("--from and --to are required")}
	}
	x, err := store.ExportCluster(ctx, *from, *cluster, store.PasswordFile(*fromPassword))
	if err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	if err := store.ImportCluster(ctx, *to, x, store.PasswordFile(*toPassword)); err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	history := "no RBAC history"
	if at := x.HistoryFrom(); !at.IsZero() {
		history = "RBAC history since " + at.Format(time.RFC3339)
	}
	log.Printf("copied cluster %q from %s to %s: %d usage rows, %d events seen, %d cursors, %d exceptions, %d ServiceAccount creations, %s",
		*cluster, *from, *to, len(x.Usage), x.Window.EventsSeen, len(x.Cursors), len(x.Exceptions), len(x.Births), history)
	return nil
}

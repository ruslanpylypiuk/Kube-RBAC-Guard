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
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/metrics"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// The API server gives up on a batch about two minutes after forming it (up
// to 30s of batching, then about 80s of backoff). A webhook collector that
// starts more than webhookIdleGap after its last stored event may have
// missed batches, so it records a gap; the margin errs toward reporting one.
const webhookIdleGap = time.Minute

var (
	fileFlags    = []string{"audit-log", "follow", "start", "poll-interval"}
	webhookFlags = []string{"listen", "tls-cert-file", "tls-key-file", "insecure-http", "max-body-bytes", "max-concurrent-batches"}
)

func runCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	db := fs.String("db", "kuberbacguard.db", "SQLite database file")
	cluster := fs.String("cluster", "default", "cluster name recorded with every access")
	mode := fs.String("mode", "file", "event source: file (tail --audit-log) or webhook (receive the API server audit webhook on --listen)")
	auditLog := fs.String("audit-log", "", "file mode: path of the API server audit log (--audit-log-path)")
	follow := fs.Bool("follow", true, "file mode: keep reading as the log grows; false stops at the end of the log")
	start := fs.String("start", "beginning", "file mode: where to start without a saved cursor: beginning or end")
	poll := fs.Duration("poll-interval", time.Second, "file mode: how often the log is checked for new lines")
	listen := fs.String("listen", ":8443", "webhook mode: address to receive audit batches on")
	certFile := fs.String("tls-cert-file", "", "webhook mode: TLS certificate (PEM)")
	keyFile := fs.String("tls-key-file", "", "webhook mode: TLS private key (PEM)")
	insecureHTTP := fs.Bool("insecure-http", false, "webhook mode: serve plain HTTP instead of TLS")
	maxBody := fs.Int64("max-body-bytes", 2<<20, "webhook mode: largest accepted batch; larger ones get 413")
	maxConcurrent := fs.Int("max-concurrent-batches", 4, "webhook mode: batches read at once; more wait up to 5s, then get 429")
	flushEvery := fs.Duration("flush-interval", 10*time.Second, "how often counts and the cursor are saved")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules, then in-cluster)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	noSnapshot := fs.Bool("no-snapshot", false, "do not read RBAC; object names are not recorded and resourceNames grants report Unobservable")
	refresh := fs.Duration("snapshot-refresh", 5*time.Minute, "how often the RBAC snapshot is reread")
	metricsListen := fs.String("metrics-listen", ":9090", "address for /metrics and /healthz; empty disables them")
	if err := fs.Parse(args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	misplaced := func(names []string) error {
		for _, n := range names {
			if set[n] {
				return fmt.Errorf("collect: --%s does not apply to --mode %s", n, *mode)
			}
		}
		return nil
	}

	m := metrics.New()
	cfg := collect.Config{
		Cluster:         *cluster,
		FlushInterval:   *flushEvery,
		SnapshotRefresh: *refresh,
		Observer:        m,
		Logf:            log.Printf,
	}
	var (
		src  collect.Source
		wire func(c *collect.Collector)
		what string
	)
	switch *mode {
	case "file":
		if err := misplaced(webhookFlags); err != nil {
			return err
		}
		if *auditLog == "" {
			return fmt.Errorf("collect: --audit-log is required in file mode")
		}
		path, err := filepath.Abs(*auditLog)
		if err != nil {
			return err
		}
		if *start != "beginning" && *start != "end" {
			return fmt.Errorf("collect: --start must be beginning or end")
		}
		f := &source.File{Path: path, Follow: *follow, StartAtEnd: *start == "end", PollInterval: *poll, Logf: log.Printf}
		cfg.SourceID = f.ID()
		src, what = f, *auditLog
		wire = func(c *collect.Collector) { f.Gap = c.RecordGap }
	case "webhook":
		if err := misplaced(fileFlags); err != nil {
			return err
		}
		tlsFiles := *certFile != "" || *keyFile != ""
		switch {
		case tlsFiles && (*certFile == "" || *keyFile == ""):
			return fmt.Errorf("collect: --tls-cert-file and --tls-key-file go together")
		case tlsFiles && *insecureHTTP:
			return fmt.Errorf("collect: --insecure-http conflicts with --tls-cert-file")
		case !tlsFiles && !*insecureHTTP:
			return fmt.Errorf("collect: webhook mode needs --tls-cert-file and --tls-key-file, or --insecure-http")
		}
		w := &source.Webhook{Listen: *listen, CertFile: *certFile, KeyFile: *keyFile, MaxBodyBytes: *maxBody,
			MaxConcurrent: *maxConcurrent, Answered: m.WebhookBatch, Logf: log.Printf}
		cfg.SourceID = w.ID()
		cfg.IdleGap = webhookIdleGap
		src, what = w, "audit webhook on "+*listen
		wire = func(c *collect.Collector) {
			w.Commit = c.Flush
			w.Batch = c.RecordBatch
			w.Throttled = c.RecordThrottled
		}
	default:
		return fmt.Errorf("collect: --mode must be file or webhook")
	}

	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()

	if !*noSnapshot {
		cs, err := kube.Client(*kubeconfig, *kubeContext)
		if err != nil {
			log.Printf("no Kubernetes client, object names are recorded only for known patterns: %v", err)
		} else {
			cfg.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) }
		}
	}
	c := collect.New(cfg, st)
	wire(c)
	if *metricsListen != "" {
		addr, stop, err := metrics.Start(*metricsListen, m.Handler(c.Err))
		if err != nil {
			return fmt.Errorf("collect: metrics: %w", err)
		}
		defer stop()
		log.Printf("serving /metrics and /healthz on %s", addr)
	}
	log.Printf("collecting %s into %s for cluster %q", what, *db, *cluster)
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

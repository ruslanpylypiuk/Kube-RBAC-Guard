package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/metrics"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// The API server drops a batch about 90 seconds after it first sent it: five
// attempts, with 81 to 98s of backoff between them by default. A webhook
// collector that starts more than webhookIdleGap after its last stored event
// may have missed batches, so it records a gap; the margin errs toward
// reporting one.
const webhookIdleGap = time.Minute

// eksMinInterval keeps one collector to 2 FilterLogEvents requests a second,
// well under the smallest per-account quota (5 in some regions), which other
// readers of the account share.
const eksMinInterval = 500 * time.Millisecond

var (
	fileFlags    = []string{"audit-log", "start"}
	pollFlags    = []string{"follow", "poll-interval"}
	webhookFlags = []string{"listen", "tls-cert-file", "tls-key-file", "tls-client-ca-file", "insecure-http", "max-body-bytes", "max-concurrent-batches"}
	eksFlags     = []string{"eks-cluster", "region", "log-group", "since", "settle", "late", "margin", "class-quiet-gap", "reset-cursor"}
)

func runCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	db := fs.String("db", "kuberbacguard.db", "database: a SQLite file, or a postgres://user@host/db URL without a password, which webhook and eks collectors of one cluster may share")
	dbPasswordFile := fs.String("db-password-file", "", "file holding the password of a postgres:// --db, read for every connection, so a rotated password needs no restart (default: PGPASSWORD)")
	cluster := fs.String("cluster", "default", "cluster name recorded with every access")
	mode := fs.String("mode", "file", "event source: file (tail --audit-log), webhook (receive the API server audit webhook on --listen) or eks (read an EKS cluster's audit log from CloudWatch Logs)")
	auditLog := fs.String("audit-log", "", "file mode: path of the API server audit log (--audit-log-path)")
	follow := fs.Bool("follow", true, "file and eks mode: keep reading; false reads what is there and stops (eks: records that reach the log late are read by the next run)")
	start := fs.String("start", "beginning", "file mode: where to start without a saved cursor: beginning or end")
	poll := fs.Duration("poll-interval", 0, "file mode: how often the log is checked for new lines (default 1s); eks mode: how often CloudWatch Logs is searched (default 30s)")
	eksCluster := fs.String("eks-cluster", "", "eks mode: EKS cluster name; also the default --cluster")
	region := fs.String("region", "", "eks mode: AWS region of the cluster (default: AWS_REGION or the profile's region)")
	logGroup := fs.String("log-group", "", "eks mode: log group of the control-plane logs (default /aws/eks/<eks-cluster>/cluster)")
	since := fs.Duration("since", 7*24*time.Hour, "eks mode: history read at the first start")
	settle := fs.Duration("settle", 5*time.Minute, "eks mode: how far behind the log's clock the head pass reads; saved in the cursor")
	late := fs.Duration("late", time.Hour, "eks mode: how far behind the late pass reads; a record that reaches the log more than --late minus --margin after its time is not read; saved in the cursor")
	margin := fs.Duration("margin", 2*time.Minute, "eks mode: how long a record may take to become searchable after it reached the log; saved in the cursor")
	quietGap := fs.Duration("quiet-gap", 10*time.Minute, "a silence of the whole log at least this long is recorded as a gap; in file and webhook mode it is time nothing was written, which the log does not cover; 0 turns it off")
	classQuietGap := fs.Duration("class-quiet-gap", 6*time.Hour, "eks mode: a silence of get, list or watch requests this long while others arrive makes that verb's grants Unobservable; 0 turns it off")
	resetCursor := fs.Bool("reset-cursor", false, "eks mode: replace the saved --settle, --late and --margin; both passes restart at the older position, so up to --late of records may be counted twice")
	listen := fs.String("listen", ":8443", "webhook mode: address to receive audit batches on")
	certFile := fs.String("tls-cert-file", "", "webhook mode: TLS certificate (PEM)")
	keyFile := fs.String("tls-key-file", "", "webhook mode: TLS private key (PEM)")
	clientCA := fs.String("tls-client-ca-file", "", "webhook mode: accept batches only from a caller whose client certificate this CA (PEM) signed; empty accepts any caller")
	insecureHTTP := fs.Bool("insecure-http", false, "webhook mode: serve plain HTTP instead of TLS")
	maxBody := fs.Int64("max-body-bytes", 2<<20, "webhook mode: largest accepted batch; larger ones get 413")
	maxConcurrent := fs.Int("max-concurrent-batches", 4, "webhook mode: batches read at once; more wait up to 5s, then get 429")
	flushEvery := fs.Duration("flush-interval", 10*time.Second, "how often counts and the cursor are saved")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the RBAC snapshot (default: standard loading rules, then in-cluster)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	noSnapshot := fs.Bool("no-snapshot", false, "do not read RBAC; object names are not recorded, resourceNames grants report Unobservable, and no history of the RBAC is kept")
	clusterUID := fs.String("cluster-uid", "", "the cluster's identity, stored with its window; a flush under the same --cluster with another identity is refused (default: the UID of ClusterRole cluster-admin in the RBAC snapshot)")
	refresh := fs.Duration("snapshot-refresh", 5*time.Minute, "how often the RBAC is reread, for its object names and its history; at 1h or more, an object that changed between two reads is dated as a whole by the later one")
	publish := fs.Bool("publish-snapshot", false, "at every --snapshot-refresh also list pods and the workloads that own them, CronJobs among them, and store the RBAC and the workloads in --db, for report and generate --rbac stored")
	policyFile := fs.String("audit-policy-file", "", "the audit policy the API server runs with (its --audit-policy-file), stored in --db for every report: what it may keep out of the log reads Unobservable; read once, at the start")
	metricsListen := fs.String("metrics-listen", "127.0.0.1:9090", "address for /metrics and /healthz; empty disables them")
	if err := parseFlags(fs, args); err != nil {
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

	policies, err := readPolicy(*policyFile)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	m := metrics.New()
	cfg := collect.Config{
		Cluster:         *cluster,
		ClusterUID:      *clusterUID,
		FlushInterval:   *flushEvery,
		SnapshotRefresh: *refresh,
		Observer:        m,
		Logf:            log.Printf,
	}
	if len(policies) > 0 {
		cfg.AuditPolicy = policies[0].Policy
	}
	var (
		src  collect.Source
		wire func(c *collect.Collector)
		what string
	)
	switch *mode {
	case "file":
		if err := misplaced(slices.Concat(webhookFlags, eksFlags)); err != nil {
			return err
		}
		if *auditLog == "" {
			return fmt.Errorf("collect: --audit-log is required in file mode")
		}
		path, err := filepath.Abs(*auditLog)
		if err != nil {
			return err
		}
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("collect: --audit-log: %w", err)
		}
		if *start != "beginning" && *start != "end" {
			return fmt.Errorf("collect: --start must be beginning or end")
		}
		f := &source.File{Path: path, Follow: *follow, StartAtEnd: *start == "end", PollInterval: cmp.Or(*poll, time.Second), Logf: log.Printf}
		cfg.SourceID = f.ID()
		cfg.QuietGap = *quietGap
		src, what = f, *auditLog
		wire = func(c *collect.Collector) { f.Gap = func(msg string) { c.RecordGap(rbac.Gap{Msg: msg}) } }
	case "webhook":
		if err := misplaced(slices.Concat(fileFlags, pollFlags, eksFlags)); err != nil {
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
		case *clientCA != "" && !tlsFiles:
			return fmt.Errorf("collect: --tls-client-ca-file needs --tls-cert-file and --tls-key-file")
		}
		w := &source.Webhook{Listen: *listen, CertFile: *certFile, KeyFile: *keyFile, ClientCAFile: *clientCA, MaxBodyBytes: *maxBody,
			MaxConcurrent: *maxConcurrent, Answered: m.WebhookBatch, Redelivered: m.Redelivered,
			HandshakeFailed: m.TLSHandshakeFailed, CertificateLoaded: m.WebhookCertificate, Logf: log.Printf}
		cfg.SourceID = w.ID()
		cfg.IdleGap = webhookIdleGap
		cfg.QuietGap = *quietGap
		src, what = w, "audit webhook on "+*listen
		wire = func(c *collect.Collector) {
			w.Commit = c.CommitBatch
			w.Rejected = c.RecordRejected
			w.Throttled = c.RecordThrottled
		}
	case "eks":
		if err := misplaced(slices.Concat(fileFlags, webhookFlags)); err != nil {
			return err
		}
		if *eksCluster == "" {
			return fmt.Errorf("collect: --eks-cluster is required in eks mode")
		}
		if !set["cluster"] {
			*cluster = *eksCluster
			cfg.Cluster = *eksCluster
		}
		cw, err := source.NewEKS(ctx, *region, *eksCluster, *logGroup)
		if err != nil {
			return fmt.Errorf("collect: %w", err)
		}
		e := &source.Cloud{ID: cw.ID(), Search: cw, Since: *since, QuietGap: *quietGap, ClassQuietGap: *classQuietGap,
			Lateness: source.Lateness{Settle: *settle, Late: *late, Margin: *margin}, Follow: *follow, Reset: *resetCursor,
			Poll: cmp.Or(*poll, 30*time.Second), MinInterval: eksMinInterval, Requests: m.SourceRequest, Lag: m.SourceLag, Logf: log.Printf}
		cfg.SourceID = e.ID
		// No IdleGap: a cloud log keeps the records of the downtime, which
		// the restart reads; only a silent log is a gap, found by QuietGap.
		src, what = e, cw.LogGroup+" in "+cw.Region
		wire = func(c *collect.Collector) { e.Gap, e.Advance = c.RecordGap, c.Advance }
	default:
		return fmt.Errorf("collect: --mode must be file, webhook or eks")
	}

	// Every key and window starts from these, and no store can hold a value
	// that is not text in one database and the same key in another.
	for _, v := range [][2]string{{"--cluster", cfg.Cluster}, {"--cluster-uid", cfg.ClusterUID}, {"the source ID", cfg.SourceID}} {
		if audit.Text(v[1]) != v[1] {
			return fmt.Errorf("collect: %s %q holds a NUL or bytes that are not UTF-8", v[0], v[1])
		}
	}
	if *publish && *noSnapshot {
		return fmt.Errorf("collect: --publish-snapshot stores the RBAC that --no-snapshot does not read")
	}
	postgres := store.IsPostgres(*db)
	switch {
	case postgres && *mode == "file":
		return fmt.Errorf("collect: --mode file writes a SQLite --db only: the log of every API server has one source ID, " +
			"so collectors on several nodes would share one cursor; collect them into Postgres with --mode webhook")
	case postgres && *noSnapshot && *clusterUID == "":
		return fmt.Errorf("collect: --no-snapshot needs --cluster-uid with a postgres:// --db, which refuses a flush that carries no cluster identity")
	}

	st, err := store.Open(*db, store.PasswordFile(*dbPasswordFile))
	if err != nil {
		return err
	}
	defer st.Close()

	if !*noSnapshot {
		cs, err := kube.Client(*kubeconfig, *kubeContext)
		if err != nil && postgres && *clusterUID == "" {
			return fmt.Errorf("collect: no Kubernetes client to read the cluster's identity with, which a postgres:// --db needs: pass --cluster-uid (%w)", err)
		}
		if err != nil && *publish {
			return fmt.Errorf("collect: no Kubernetes client to read the RBAC of --publish-snapshot with: %w", err)
		}
		if err != nil {
			log.Printf("no Kubernetes client, object names are recorded only for known patterns (pass --no-snapshot to go without one): %v", err)
		} else {
			cfg.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) }
			cfg.Identity = kube.Identity
			if *publish {
				cfg.Workloads = func(ctx context.Context) (rbac.Workloads, error) { return kube.ListWorkloads(ctx, cs) }
			}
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
	w, err := st.Window(context.WithoutCancel(ctx), *cluster)
	if err != nil {
		return err
	}
	if w.EventsSeen == 0 {
		log.Printf("no events recorded for cluster %q yet: %d malformed, %d truncated", *cluster, w.EventsMalformed, w.EventsTruncated)
		return nil
	}
	span := "no event times recorded"
	if !w.Start.IsZero() {
		span = "window " + w.Start.Format(time.RFC3339) + " to " + w.End.Format(time.RFC3339)
	}
	why := ""
	if ignored := report.Ignored(w); len(ignored) > 0 {
		why = " (" + strings.Join(ignored, ", ") + ")"
	}
	log.Printf("%s: %d events seen: %d counted, %d denied, %d ignored%s; %d malformed, %d truncated",
		span, w.EventsSeen, w.EventsCounted, w.EventsDenied,
		w.EventsSeen-w.EventsCounted-w.EventsDenied, why, w.EventsMalformed, w.EventsTruncated)
	for _, warning := range []string{report.NothingCounted(w), report.Uncredited(w)} {
		if warning != "" {
			log.Printf("warning: %s", warning)
		}
	}
	return nil
}

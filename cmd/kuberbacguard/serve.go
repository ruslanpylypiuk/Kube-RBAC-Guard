package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/ui"
)

var authFlags = map[string][]string{
	"basic": {"htpasswd-file"},
	"proxy": {"proxy-user-header", "proxy-trusted-cidrs"},
	"oidc": {"external-url", "oidc-issuer-url", "oidc-client-id", "oidc-client-secret-file", "oidc-scopes",
		"oidc-allowed-emails", "oidc-allowed-groups", "oidc-groups-claim", "oidc-allow-any", "session-key-file", "session-ttl"},
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	db := fs.String("db", "kuberbacguard.db", "database written by collect: a SQLite file, or a postgres://user@host/db URL without a password; serve writes only its exceptions table, and it may not exist yet")
	dbPasswordFile := fs.String("db-password-file", "", "file holding the password of a postgres:// --db, read for every connection (default: PGPASSWORD)")
	cluster := fs.String("cluster", "default", "cluster name used by collect")
	allClusters := fs.Bool("all-clusters", false, "serve every cluster in the database, with a switcher in the page, each by the RBAC its collector stored with --publish-snapshot; no Kubernetes API is asked")
	inMemory := fs.Int("clusters-in-memory", 3, "all-clusters: how many clusters keep their views in memory; the one asked for least recently is read again when it is opened")
	listen := fs.String("listen", "127.0.0.1:8080", "address for the UI and /api/v1/view")
	healthListen := fs.String("health-listen", ":8081", "address for /healthz; empty disables it")
	refresh := fs.Duration("refresh", 5*time.Minute, "how often the view is rebuilt from the store and the API")
	maxRBACAge := fs.Duration("max-rbac-age", 15*time.Minute, "propose nothing once RBAC was last read from the API this long ago; a request then waits for a read")
	maxAuditLag := fs.Duration("max-audit-lag", 15*time.Minute,
		"propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it")
	readOnly := fs.Bool("read-only", false, "refuse to add or remove exceptions, and offer no such action in the page")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig (default: standard loading rules, then in-cluster)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	snapshotFile := fs.String("snapshot-file", "", "read RBAC from this file ("+rbac.SnapshotCommand+") instead of the API; the view then has no workloads")
	policyFile := fs.String("audit-policy-file", "", policyFlag+"; read once, at the start")
	mode := fs.String("auth", "none", "sign-in: none (loopback --listen only), basic, oidc or proxy")
	htpasswdFile := fs.String("htpasswd-file", "", "basic: htpasswd file with bcrypt hashes (htpasswd -B)")
	proxyHeader := fs.String("proxy-user-header", "X-Forwarded-Email", "proxy: request header that names the signed-in user")
	proxyCIDRs := fs.String("proxy-trusted-cidrs", "127.0.0.0/8,::1/128", "proxy: comma-separated CIDRs the proxy connects from")
	externalURL := fs.String("external-url", "", "oidc: the UI's public origin, such as https://rbac.example.com")
	issuer := fs.String("oidc-issuer-url", "", "oidc: issuer URL")
	clientID := fs.String("oidc-client-id", "", "oidc: client ID")
	clientSecretFile := fs.String("oidc-client-secret-file", "", "oidc: file holding the client secret")
	scopes := fs.String("oidc-scopes", "openid,email,profile", "oidc: comma-separated scopes; add groups for a groups claim")
	allowedEmails := fs.String("oidc-allowed-emails", "", "oidc: comma-separated emails allowed in (email_verified required)")
	allowedGroups := fs.String("oidc-allowed-groups", "", "oidc: comma-separated groups allowed in")
	groupsClaim := fs.String("oidc-groups-claim", "groups", "oidc: ID token claim with the user's groups")
	allowAny := fs.Bool("oidc-allow-any", false, "oidc: admit every user of the issuer when no allow list is set")
	sessionKeyFile := fs.String("session-key-file", "", "oidc: file holding 32 random bytes, base64-encoded (openssl rand -base64 32)")
	sessionTTL := fs.Duration("session-ttl", 8*time.Hour, "oidc: how long a sign-in lasts")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *refresh <= 0 {
		return fmt.Errorf("serve: --refresh must be positive")
	}
	if *maxRBACAge <= 0 {
		return fmt.Errorf("serve: --max-rbac-age must be positive")
	}
	if *maxAuditLag <= 0 {
		return fmt.Errorf("serve: --max-audit-lag must be positive")
	}
	// Stored RBAC is as old as its collector's refresh makes it, not this one.
	if *snapshotFile == "" && !*allClusters && *refresh > *maxRBACAge {
		return fmt.Errorf("serve: --refresh %s is longer than --max-rbac-age %s, so the page would propose nothing between reads; lower --refresh or raise --max-rbac-age",
			*refresh, *maxRBACAge)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !*allClusters && set["clusters-in-memory"] {
		return fmt.Errorf("serve: --clusters-in-memory needs --all-clusters")
	}
	if *inMemory < 1 {
		return fmt.Errorf("serve: --clusters-in-memory must be at least 1")
	}
	if err := checkAllClusters(*allClusters, set); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	policies, err := readPolicy(*policyFile)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	for m, names := range authFlags {
		if m == *mode {
			continue
		}
		for _, n := range names {
			if set[n] {
				return fmt.Errorf("serve: --%s does not apply to --auth %s", n, *mode)
			}
		}
	}

	var guard auth.Mode
	switch *mode {
	case "none":
		guard, err = auth.NewNone(*listen)
	case "basic":
		if *htpasswdFile == "" {
			return fmt.Errorf("serve: --auth basic needs --htpasswd-file")
		}
		data, rerr := os.ReadFile(*htpasswdFile)
		if rerr != nil {
			return fmt.Errorf("serve: %w", rerr)
		}
		guard, err = auth.NewBasic(data)
	case "proxy":
		guard, err = auth.NewProxy(*proxyHeader, strings.Split(*proxyCIDRs, ","))
	case "oidc":
		cfg := auth.OIDCConfig{IssuerURL: *issuer, ClientID: *clientID, ExternalURL: *externalURL, Scopes: list(*scopes),
			AllowedEmails: list(*allowedEmails), AllowedGroups: list(*allowedGroups), GroupsClaim: *groupsClaim,
			AllowAny: *allowAny, SessionTTL: *sessionTTL}
		if *clientSecretFile != "" {
			secret, rerr := os.ReadFile(*clientSecretFile)
			if rerr != nil {
				return fmt.Errorf("serve: %w", rerr)
			}
			cfg.ClientSecret = strings.TrimSpace(string(secret))
		}
		if *sessionKeyFile == "" {
			return fmt.Errorf("serve: --auth oidc needs --session-key-file")
		}
		if cfg.SessionKey, err = readKey(*sessionKeyFile); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		guard, err = auth.NewOIDC(cfg)
	default:
		return fmt.Errorf("serve: --auth must be none, basic, oidc or proxy")
	}
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	cfg := ui.Config{Auth: guard, ReadOnly: *readOnly, Refresh: *refresh, MaxRBACAge: *maxRBACAge, MaxAuditLag: *maxAuditLag, Now: time.Now, Logf: log.Printf}
	var handler http.Handler
	what := "every cluster"
	if *allClusters {
		handler = (&ui.Fleet{Config: cfg, DB: *db, PasswordFile: *dbPasswordFile, InMemory: *inMemory}).Handler()
	} else {
		what = fmt.Sprintf("cluster %q", *cluster)
		l := &ui.Loader{DB: *db, Cluster: *cluster, PasswordFile: *dbPasswordFile, AuditPolicies: policies, Now: time.Now, Logf: log.Printf}
		if *snapshotFile != "" {
			l.FromFile = true
			l.Snapshot = func(context.Context) (rbac.Snapshot, error) { return kube.ReadSnapshotFile(*snapshotFile) }
			// a file has no time it was read from the cluster
			cfg.MaxRBACAge, cfg.MaxAuditLag = 0, 0
		} else {
			cs, err := kube.Client(*kubeconfig, *kubeContext)
			if err != nil {
				return fmt.Errorf("serve: no Kubernetes API to read RBAC from (%w); pass --snapshot-file to read it from a file", err)
			}
			l.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) }
			l.Workloads = func(ctx context.Context) ([]kube.Workload, error) { return kube.ListWorkloads(ctx, cs) }
		}
		handler = (&ui.Server{Config: cfg, Cluster: *cluster, Fetch: l.Fetch,
			Exceptions: &ui.Exceptions{DB: *db, Cluster: *cluster, PasswordFile: *dbPasswordFile}}).Handler()
	}

	if *healthListen != "" {
		addr, stop, err := start(*healthListen, ui.Health())
		if err != nil {
			return fmt.Errorf("serve: health: %w", err)
		}
		defer stop()
		log.Printf("serving /healthz on %s", addr)
	}
	addr, stop, err := start(*listen, handler)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer stop()
	writes := "exceptions writable"
	if *readOnly {
		writes = "read-only"
	}
	log.Printf("serving the UI on %s (auth %s, %s) from %s for %s", addr, guard.Name(), writes, *db, what)
	<-ctx.Done()
	return nil
}

// checkAllClusters refuses the flags that --all-clusters has no use for.
func checkAllClusters(all bool, set map[string]bool) error {
	for _, n := range []string{"cluster", "kubeconfig", "context", "snapshot-file"} {
		if all && set[n] {
			return fmt.Errorf("--%s does not apply to --all-clusters, which serves every cluster in the database by its stored RBAC", n)
		}
	}
	if all && set["audit-policy-file"] {
		return errors.New("--audit-policy-file does not apply to --all-clusters: give each cluster's policy to its collector, collect --audit-policy-file")
	}
	return nil
}

func start(addr string, h http.Handler) (net.Addr, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("serve %s: %v", addr, err)
		}
	}()
	return ln.Addr(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
	}, nil
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func readKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is an operator-supplied flag
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must hold 32 random bytes, base64-encoded (openssl rand -base64 32)", path)
	}
	return key, nil
}

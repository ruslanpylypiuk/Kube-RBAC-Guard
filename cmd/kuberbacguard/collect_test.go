package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

func TestCollectFlags(t *testing.T) {
	auditLog := writeFile(t, "audit.log", "")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--mode", "eks"}, "--eks-cluster is required"},
		{[]string{"--mode", "eks", "--eks-cluster", "demo", "--audit-log", "x"}, "--audit-log does not apply to --mode eks"},
		{[]string{"--mode", "eks", "--eks-cluster", "demo", "--listen", ":1"}, "--listen does not apply to --mode eks"},
		{[]string{"--mode", "file", "--audit-log", "x", "--region", "us-west-2"}, "--region does not apply to --mode file"},
		{[]string{"--mode", "webhook", "--insecure-http", "--since", "1h"}, "--since does not apply to --mode webhook"},
		{[]string{"--mode", "webhook", "--insecure-http", "--follow=false"}, "--follow does not apply to --mode webhook"},
		{[]string{"--mode", "gke"}, "--mode must be file, webhook or eks"},
		{[]string{"--mode", "webhook"}, "webhook mode needs --tls-cert-file and --tls-key-file, or --insecure-http"},
		{[]string{"--mode", "webhook", "--tls-cert-file", "tls.crt"}, "--tls-cert-file and --tls-key-file go together"},
		{[]string{"--mode", "webhook", "--tls-key-file", "tls.key"}, "--tls-cert-file and --tls-key-file go together"},
		{[]string{"--mode", "webhook", "--insecure-http", "--tls-cert-file", "tls.crt", "--tls-key-file", "tls.key"}, "--insecure-http conflicts with --tls-cert-file"},
		{[]string{"--mode", "webhook", "--insecure-http", "--tls-client-ca-file", "ca.crt"}, "--tls-client-ca-file needs --tls-cert-file and --tls-key-file"},
		{[]string{"--mode", "file"}, "--audit-log is required in file mode"},
		{[]string{"--mode", "file", "--audit-log", filepath.Join(t.TempDir(), "missing.log")}, "--audit-log: stat "},
		{[]string{"--mode", "file", "--audit-log", auditLog, "--start", "middle"}, "--start must be beginning or end"},
	}
	for _, tc := range cases {
		// A collect that wrongly starts returns at the deadline, without a
		// metrics port.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := runCollect(ctx, slices.Concat([]string{"--metrics-listen", "", "--no-snapshot"}, tc.args, []string{"--db", filepath.Join(t.TempDir(), "kbg.db")}))
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

// collect refuses at start what no store could hold, and on Postgres what
// would share a cursor or flush without an identity. None of these runs
// reaches the database.
func TestCollectRefusesAtStart(t *testing.T) {
	const pg = "postgres://krg@127.0.0.1:1/krg?sslmode=disable"
	auditLog := writeFile(t, "audit.log", "")
	sqlite := filepath.Join(t.TempDir(), "kbg.db")
	webhook := []string{"--mode", "webhook", "--insecure-http", "--listen", "127.0.0.1:0"}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--db", pg, "--mode", "file", "--audit-log", auditLog, "--no-snapshot", "--cluster-uid", "u"}, "--mode file writes a SQLite --db only"},
		{slices.Concat(webhook, []string{"--db", pg, "--no-snapshot"}), "--no-snapshot needs --cluster-uid with a postgres:// --db"},
		{slices.Concat(webhook, []string{"--db", "postgres://krg:hunter2@127.0.0.1:1/krg", "--cluster-uid", "u"}), "holds a password"},
		{slices.Concat(webhook, []string{"--db", sqlite, "--db-password-file", auditLog, "--no-snapshot"}), "a password file is for a postgres:// database"},
		{slices.Concat(webhook, []string{"--db", sqlite, "--no-snapshot", "--cluster", "a\x00b"}), `--cluster "a\x00b" holds a NUL`},
		{slices.Concat(webhook, []string{"--db", sqlite, "--no-snapshot", "--cluster-uid", "u\xff"}), `--cluster-uid "u\xff" holds a NUL`},
	}
	// A log path that is not UTF-8 makes a source ID no store accepts. macOS
	// refuses such file names, so the case runs where the file system allows one.
	oddLog := t.TempDir() + string(filepath.Separator) + "audit-\xff.log"
	if os.WriteFile(oddLog, nil, 0o600) == nil {
		cases = append(cases, struct {
			args []string
			want string
		}{[]string{"--db", sqlite, "--no-snapshot", "--mode", "file", "--audit-log", oddLog}, "the source ID \"file:"})
	}
	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := runCollect(ctx, slices.Concat([]string{"--metrics-listen", ""}, tc.args))
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want %q", tc.args, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: the refusal prints the password: %v", tc.args, err)
		}
	}
}

// A collector that would read the cluster's identity from RBAC, but has no
// Kubernetes client, does not start on Postgres.
func TestCollectNeedsAnIdentityOnPostgres(t *testing.T) {
	target := storetest.Postgres(t)
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := runCollect(ctx, []string{"--metrics-listen", "", "--mode", "webhook", "--insecure-http", "--listen", "127.0.0.1:0",
		"--db", target, "--kubeconfig", filepath.Join(t.TempDir(), "missing")})
	if err == nil || !strings.Contains(err.Error(), "no Kubernetes client to read the cluster's identity with") {
		t.Fatalf("got %v, want the identity refusal", err)
	}
}

// A collector told to publish does not start without RBAC to publish.
func TestPublishNeedsACluster(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("KUBECONFIG", missing)
	for _, tc := range []struct{ args, want string }{
		{"--no-snapshot", "--publish-snapshot stores the RBAC that --no-snapshot does not read"},
		{"--kubeconfig=" + missing, "no Kubernetes client to read the RBAC of --publish-snapshot with"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := runCollect(ctx, []string{"--metrics-listen", "", "--db", filepath.Join(t.TempDir(), "kbg.db"), "--audit-log", writeFile(t, "audit.log", ""), "--publish-snapshot", tc.args})
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.args, err, tc.want)
		}
	}
}

// awsEnv points the default AWS credential chain at static test keys and an
// in-process endpoint, away from the developer's own configuration.
func awsEnv(t *testing.T, endpoint string) {
	dir := t.TempDir()
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL":            endpoint,
		"AWS_ACCESS_KEY_ID":           "AKIDEXAMPLE",
		"AWS_SECRET_ACCESS_KEY":       "not-a-secret",
		"AWS_SESSION_TOKEN":           "",
		"AWS_REGION":                  "us-west-2",
		"AWS_PROFILE":                 "",
		"AWS_CONFIG_FILE":             filepath.Join(dir, "config"),
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "credentials"),
		"AWS_EC2_METADATA_DISABLED":   "true",
	} {
		t.Setenv(k, v)
	}
}

func TestCollectEKSNeedsARegion(t *testing.T) {
	awsEnv(t, "http://127.0.0.1:1")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	err := runCollect(context.Background(), []string{"--mode", "eks", "--eks-cluster", "demo", "--db", filepath.Join(t.TempDir(), "kbg.db")})
	if err == nil || !strings.Contains(err.Error(), "no AWS region") {
		t.Fatalf("got %v", err)
	}
}

// fakeLogs answers FilterLogEvents from records of an EKS cluster: a node
// lease update every minute (the heartbeat EKS logs) and a configmap get
// every ten.
type fakeLogs struct {
	mu     sync.Mutex
	groups map[string]int
	events []map[string]any
}

func newFakeLogs(from, to time.Time) *fakeLogs {
	f := &fakeLogs{groups: map[string]int{}}
	for at := from; at.Before(to); at = at.Add(time.Minute) {
		f.add(at, "update", "system:node:ip-10-0-1-23.us-west-2.compute.internal", "coordination.k8s.io", "leases", "kube-node-lease")
		if at.Minute()%10 == 0 {
			f.add(at.Add(time.Second), "get", "system:serviceaccount:demo:app", "", "configmaps", "demo")
		}
	}
	return f
}

func (f *fakeLogs) add(at time.Time, verb, user, group, resource, ns string) {
	ts := at.UTC().Format("2006-01-02T15:04:05.000000Z07:00")
	msg := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"%d-%s","stage":"ResponseComplete",`+
		`"requestURI":"/apis/x","verb":%q,"user":{"username":%q,"groups":["system:authenticated"]},`+
		`"objectRef":{"resource":%q,"namespace":%q,"name":"n","apiGroup":%q,"apiVersion":"v1"},"responseStatus":{"metadata":{},"code":200},`+
		`"requestReceivedTimestamp":%q,"stageTimestamp":%q,"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":""}}`,
		len(f.events), verb, verb, user, resource, ns, group, ts, ts)
	f.events = append(f.events, map[string]any{
		"eventId": fmt.Sprint(len(f.events)), "logStreamName": "kube-apiserver-audit-0123456789abcdef",
		"timestamp": at.UnixMilli(), "ingestionTime": at.Add(30 * time.Second).UnixMilli(), "message": msg,
	})
}

func (f *fakeLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LogGroupName, LogStreamNamePrefix string
		StartTime, EndTime                int64
	}
	if r.Header.Get("X-Amz-Target") != "Logs_20140328.FilterLogEvents" || json.NewDecoder(r.Body).Decode(&in) != nil ||
		in.LogStreamNamePrefix != "kube-apiserver-audit-" {
		http.Error(w, `{"__type":"InvalidParameterException","message":"unexpected request"}`, http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups[in.LogGroupName]++
	out := []map[string]any{}
	for _, e := range f.events {
		if ts := e["timestamp"].(int64); ts >= in.StartTime && ts <= in.EndTime {
			out = append(out, e)
		}
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(map[string]any{"events": out})
}

// Two one-shot runs read the heartbeat and the gets through the real flags,
// AWS configuration and client: the cluster name defaults to the EKS name,
// no idle gap is recorded for the time between runs, and the lease
// heartbeat keeps the quiet detector from reporting a gap.
func TestCollectEKSOneShot(t *testing.T) {
	now := time.Now()
	f := newFakeLogs(now.Add(-3*time.Hour).Truncate(time.Minute), now)
	srv := httptest.NewServer(f)
	defer srv.Close()
	awsEnv(t, srv.URL)
	db := filepath.Join(t.TempDir(), "kbg.db")
	args := []string{"--mode", "eks", "--eks-cluster", "demo", "--follow=false", "--no-snapshot", "--metrics-listen", "", "--db", db}
	for range 2 {
		if err := runCollect(context.Background(), args); err != nil {
			t.Fatal(err)
		}
	}
	if f.groups["/aws/eks/demo/cluster"] == 0 || len(f.groups) != 1 {
		t.Fatalf("log groups searched: %v", f.groups)
	}
	st, err := store.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	us, w, err := st.Usage(context.Background(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Gaps) != 0 || w.EventsCounted < 170 || len(us) != 2 || w.Settled.IsZero() ||
		w.Seen["verb:get"].Last.IsZero() || len(w.Sources) != 1 || w.Sources[0] != "eks:us-west-2//aws/eks/demo/cluster" {
		t.Fatalf("window %+v\nusage %+v", w, us)
	}
}

// collect --mode webhook stores a batch before it answers 200, counts a
// batch it rejects, so the report can warn of the events lost with it,
// serves /metrics and /healthz, and saves what it holds when stopped.
func TestCollectWebhook(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	var logged syncBuffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runCollect(ctx, []string{"--mode", "webhook", "--insecure-http", "--listen", "127.0.0.1:0", "--metrics-listen", "127.0.0.1:0",
			"--no-snapshot", "--cluster", "demo", "--db", db})
	}()
	hookAt, metricsAt := regexp.MustCompile(`receiving audit webhook batches on (http://\S+)`), regexp.MustCompile(`serving /metrics and /healthz on (\S+)`)
	var hook, metricsAddr string
	for deadline := time.Now().Add(10 * time.Second); hook == "" || metricsAddr == ""; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("collect returned %v:\n%s", err, logged.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("collect did not start:\n%s", logged.String())
		}
		if m := hookAt.FindStringSubmatch(logged.String()); m != nil {
			hook = m[1]
		}
		if m := metricsAt.FindStringSubmatch(logged.String()); m != nil {
			metricsAddr = m[1]
		}
	}
	post := func(body string) int {
		t.Helper()
		resp, err := http.Post(hook, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + strings.Join(events(3, "allow"), ",") + `]}`); code != http.StatusOK {
		t.Fatalf("batch = %d", code)
	}
	usage := func() rbac.Window {
		t.Helper()
		st, err := store.OpenReadOnly(db)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		_, w, err := st.Usage(context.Background(), "demo")
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if w := usage(); w.EventsCounted != 3 {
		t.Fatalf("after the 200, %d events are stored, want 3", w.EventsCounted)
	}
	if code := post(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1"}`); code != http.StatusBadRequest {
		t.Fatalf("a batch without items = %d", code)
	}
	for path, want := range map[string]string{"/metrics": "kuberbacguard_webhook_batches_total", "/healthz": "ok"} {
		resp, err := http.Get("http://" + metricsAddr + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("GET %s = %d, lacks %q", path, resp.StatusCode, want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("collect: %v", err)
	}
	for _, addr := range []string{strings.TrimPrefix(hook, "http://"), metricsAddr} {
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			t.Errorf("%s still accepts connections after collect returned", addr)
		}
	}
	if w := usage(); w.WebhookBatches != (rbac.WebhookBatches{Received: 1, Rejected: 1}) || !slices.Equal(w.Sources, []string{"webhook"}) {
		t.Errorf("batches %+v, sources %q; want 1 received and 1 rejected, from the webhook", w.WebhookBatches, w.Sources)
	}
}

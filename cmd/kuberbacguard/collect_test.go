package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func TestCollectFlags(t *testing.T) {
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
	}
	for _, tc := range cases {
		err := runCollect(context.Background(), append(tc.args, "--db", filepath.Join(t.TempDir(), "kbg.db")))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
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
	st, err := store.Open(db)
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

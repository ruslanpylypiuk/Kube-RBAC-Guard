package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

// eachStore runs test on a new database of each store.
func eachStore(t *testing.T, test func(t *testing.T, db string)) {
	t.Run("sqlite", func(t *testing.T) { test(t, filepath.Join(t.TempDir(), "kbg.db")) })
	t.Run("postgres", func(t *testing.T) { test(t, storetest.Postgres(t)) })
}

// seedStored writes the fixture's usage under a window that ends at end into
// db, and, unless readAt is zero, the fixture's RBAC as read then, with a
// workload that did not run and one that started before the window.
func seedStored(t *testing.T, db string, end, readAt time.Time) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window  `json:"window"`
		Usage  []rbac.Usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	in.Window.End, in.Window.ClusterUID = end, "uid-a"
	w, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Flush(ctx, in.Usage, in.Window, rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	if readAt.IsZero() {
		return
	}
	snap, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	storeRBAC(t, w, store.Snapshot{Cluster: "fixture", RBAC: snap, Workloads: rbac.Workloads{Read: true, Unlisted: []string{"daemonsets"}, Items: []rbac.Workload{
		{Namespace: "ci", Kind: "CronJob", Name: "release", ServiceAccount: "deployer", Schedule: "0 3 1 * *", Suspended: true},
		{Namespace: "demo", Kind: "Deployment", Name: "excess", ServiceAccount: "excess", Pods: []string{"excess-1"}, Started: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
	}}}, "uid-a", readAt)
}

// storeRBAC stores s as a collector that publishes does.
func storeRBAC(t *testing.T, w store.Writer, s store.Snapshot, uid string, readAt time.Time) {
	t.Helper()
	o := w.Observe(context.Background(), store.RBACRead{Snapshot: s, ClusterUID: uid, Began: readAt, Publish: true})
	if err := errors.Join(o.History, o.Snapshot); err != nil {
		t.Fatal(err)
	}
}

// runJSON runs report, or generate for every identity, on cluster "fixture"
// of db.
func runJSON(cmd, db string, args ...string) (string, error) {
	args = append([]string{"--db", db, "--cluster", "fixture", "--format", "json"}, args...)
	var out bytes.Buffer
	var err error
	if cmd == "generate" {
		err = runGenerate(context.Background(), append(args, "--all"), &out)
	} else {
		err = runReport(context.Background(), args, &out)
	}
	return out.String(), err
}

// runStored is runJSON with --rbac stored, where no kubeconfig leads to a
// cluster, on a machine whose clock is off by skew.
func runStored(t *testing.T, cmd, db string, skew time.Duration, args ...string) (string, error) {
	t.Helper()
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	now = func() time.Time { return time.Now().Add(skew) }
	defer func() { now = time.Now }()
	return runJSON(cmd, db, append([]string{"--rbac", "stored"}, args...)...)
}

// fakeAPI serves the RBAC snapshot, a pod of demo/excess that a Deployment
// started before the fixture's window, and a monthly CronJob of ci/deployer.
func fakeAPI(t *testing.T, snap rbac.Snapshot, forbidden ...string) *httptest.Server {
	t.Helper()
	const group = "/apis/rbac.authorization.k8s.io/v1/"
	created := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	monthly := batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "release", CreationTimestamp: metav1.NewTime(created)}, Spec: batchv1.CronJobSpec{Schedule: "0 3 1 * *"}}
	monthly.Spec.JobTemplate.Spec.Template.Spec.ServiceAccountName = "deployer"
	lists := map[string]any{
		group + "roles":               rbacv1.RoleList{Items: snap.Roles},
		group + "clusterroles":        rbacv1.ClusterRoleList{Items: snap.ClusterRoles},
		group + "rolebindings":        rbacv1.RoleBindingList{Items: snap.RoleBindings},
		group + "clusterrolebindings": rbacv1.ClusterRoleBindingList{Items: snap.ClusterRoleBindings},
		"/api/v1/pods": corev1.PodList{Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "excess-1"},
			Spec: corev1.PodSpec{ServiceAccountName: "excess"}, Status: corev1.PodStatus{StartTime: new(metav1.NewTime(created))}}}},
		"/apis/apps/v1/replicasets":  struct{}{},
		"/apis/apps/v1/deployments":  struct{}{},
		"/apis/apps/v1/statefulsets": struct{}{},
		"/apis/apps/v1/daemonsets":   struct{}{},
		"/apis/batch/v1/jobs":        struct{}{},
		"/apis/batch/v1/cronjobs":    batchv1.CronJobList{Items: []batchv1.CronJob{monthly}},
	}
	for _, path := range forbidden {
		delete(lists, path)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		list, ok := lists[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			list = metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden}
		}
		if err := json.NewEncoder(w).Encode(list); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// publish runs collect --publish-snapshot against api until it has stored a
// snapshot in db, and returns that.
func publish(t *testing.T, db, kubeconfig string) store.StoredSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runCollect(ctx, []string{"--db", db, "--cluster", "fixture", "--cluster-uid", "uid-a", "--mode", "webhook", "--insecure-http",
			"--listen", "127.0.0.1:0", "--metrics-listen", "", "--kubeconfig", kubeconfig, "--publish-snapshot"})
	}()
	r, err := store.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for {
		s, found, err := r.Snapshot(ctx, "fixture")
		if err != nil {
			t.Fatalf("no snapshot stored: %v", err)
		}
		if found {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return s
		}
		select {
		case err := <-done:
			t.Fatalf("collect ended before it stored a snapshot: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// A collector stores the RBAC of its cluster. Once the cluster is gone,
// report and generate read it from the database and write what they wrote
// from the API, and with --rbac live they fail.
func TestStoredRBACNeedsNoCluster(t *testing.T) {
	snap, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	eachStore(t, func(t *testing.T, db string) {
		seedStored(t, db, time.Now(), time.Time{})
		api := fakeAPI(t, snap)
		kubeconfig := writeFile(t, "kubeconfig", strings.Replace(fakeKubeconfig, "https://127.0.0.1:1", api.URL, 1))
		if s := publish(t, db, kubeconfig); !s.Workloads.Read || len(s.Workloads.Items) != 2 || s.Workloads.Unlisted != nil {
			t.Errorf("stored workloads %+v; want the CronJob of ci/deployer and the pod of demo/excess", s.Workloads)
		}

		at := time.Now()
		now = func() time.Time { return at }
		defer func() { now = time.Now }()
		live := map[string]string{}
		for _, cmd := range []string{"report", "generate"} {
			if live[cmd], err = runJSON(cmd, db, "--kubeconfig", kubeconfig); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.Contains(live["report"], `"Unused"`) || !strings.Contains(live["generate"], `"dropped"`) {
			t.Fatal("the fixture has nothing Unused to report, or nothing to drop")
		}
		// Nothing of ci/deployer may go, so generate --all has no plan for it.
		if note := "its Pod demo/excess-1 started before the window"; !strings.Contains(live["report"], "its CronJob ci/release ") ||
			!strings.Contains(live["report"], note) || !strings.Contains(live["generate"], note) || strings.Contains(live["generate"], `"deployer"`) {
			t.Error("the report or the plans do not heed the workloads")
		}

		api.Close()
		for cmd, want := range live {
			if got, err := runJSON(cmd, db, "--rbac", "stored"); err != nil || got != want {
				t.Errorf("%s --rbac stored: %v; the output differs from the one read from the API", cmd, err)
			}
			if _, err := runJSON(cmd, db, "--kubeconfig", kubeconfig); err == nil {
				t.Errorf("%s --rbac live read the cluster after it was gone", cmd)
			}
		}
	})
}

// A login that may not list a kind of workload gets the report it can have,
// from the API and from what a collector with that login stored, and both say
// what is missing. A forbidden CronJob's verdicts are as if there were none, and
// one that may be listed needs no pods, as in the pod of the default chart.
func TestForbiddenWorkloadsAreSaid(t *testing.T) {
	snap, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		forbidden  []string
		cronJob    bool
	}{
		{"cronjobs and deployments", "Of the cluster's workloads, cronjobs, deployments were not listed", []string{"/apis/batch/v1/cronjobs", "/apis/apps/v1/deployments"}, false},
		{"pods and what leads to a workload", "Of the cluster's workloads, jobs, pods, replicasets were not listed", []string{"/api/v1/pods", "/apis/apps/v1/replicasets", "/apis/batch/v1/jobs"}, true},
		{"all", "The cluster's workloads were not read", []string{"/api/v1/pods", "/apis/apps/v1/replicasets", "/apis/batch/v1/jobs", "/apis/batch/v1/cronjobs",
			"/apis/apps/v1/deployments", "/apis/apps/v1/statefulsets", "/apis/apps/v1/daemonsets"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "kbg.db")
			seedStored(t, db, time.Now(), time.Time{})
			kubeconfig := writeFile(t, "kubeconfig", strings.Replace(fakeKubeconfig, "https://127.0.0.1:1", fakeAPI(t, snap, tc.forbidden...).URL, 1))
			publish(t, db, kubeconfig)
			for _, args := range [][]string{{"--kubeconfig", kubeconfig}, {"--rbac", "stored"}} {
				out, err := runJSON("report", db, args...)
				if err != nil {
					t.Fatal(err)
				}
				var r report.Report
				if err := json.Unmarshal([]byte(out), &r); err != nil {
					t.Fatal(err)
				}
				if said := strings.Join(r.Confidence, "\n"); !strings.Contains(said, tc.want) {
					t.Errorf("%s: confidence %q lacks %q", args[0], said, tc.want)
				}
				if strings.Contains(out, "its CronJob ci/release ") != tc.cronJob || r.Summary.Unused == 0 {
					t.Errorf("%s: summary %+v, and the CronJob is known: want %t", args[0], r.Summary, tc.cronJob)
				}
				if out, err = runJSON("generate", db, args...); err != nil || !strings.Contains(out, tc.want) {
					t.Errorf("generate %s: %v; it does not say %q", args[0], err, tc.want)
				}
			}
		})
	}
}

// RBAC read from the API longer ago than --max-rbac-age is refused with its
// age, and prints nothing. The machine's own clock, a day off either way,
// changes neither the refusal nor what is reported within the limit.
func TestOldStoredRBACIsRefused(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		read := time.Now().Add(-20 * time.Minute)
		seedStored(t, db, read, read)
		var reports []report.Report
		for _, skew := range []time.Duration{0, -24 * time.Hour, 24 * time.Hour} {
			for _, cmd := range []string{"report", "generate"} {
				out, err := runStored(t, cmd, db, skew)
				want := fmt.Sprintf(`%s: read RBAC snapshot: the stored RBAC of cluster "fixture" was last read from the API at %s, 20m ago`, cmd, report.Stamp(read))
				if err == nil || !strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), "--max-rbac-age 1h") || out != "" {
					t.Errorf("%s, clock off by %v: %v, printed %d bytes; want a refusal that starts %q", cmd, skew, err, len(out), want)
				}
			}
			out, err := runStored(t, "report", db, skew, "--max-rbac-age", "1h")
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			r.GeneratedAt = time.Time{}
			reports = append(reports, r)
		}
		if reports[0].Summary.Unused == 0 || len(reports[0].Warnings) > 0 {
			t.Errorf("within the limit: summary %+v, warnings %q", reports[0].Summary, reports[0].Warnings)
		}
		for _, r := range reports[1:] {
			if !reflect.DeepEqual(r, reports[0]) {
				t.Errorf("the machine's clock changed the report: summary %+v, warnings %q", r.Summary, r.Warnings)
			}
		}
	})
}

// The --max-rbac-age that a refusal suggests is one report and generate
// parse, and it accepts the stored RBAC, also where it comes to whole days.
func TestSuggestedMaxRBACAgeIsAccepted(t *testing.T) {
	for _, age := range []time.Duration{20 * time.Minute, 24 * time.Hour, 47*time.Hour + 10*time.Minute, 72 * time.Hour} {
		db := filepath.Join(t.TempDir(), "kbg.db")
		read := time.Now().Add(-age)
		seedStored(t, db, read, read)
		for _, cmd := range []string{"report", "generate"} {
			_, err := runStored(t, cmd, db, 0)
			if err == nil {
				t.Errorf("%s of RBAC %s old is not refused", cmd, age)
				continue
			}
			value := suggested(t, err.Error(), "--max-rbac-age")
			if _, err := runStored(t, cmd, db, 0, "--max-rbac-age", value); err != nil {
				t.Errorf("RBAC %s old: %s --max-rbac-age %s: %v", age, cmd, value, err)
			}
		}
	}
}

// A cluster whose collector stored no RBAC, or stored it under a later time
// than the database has now, is refused.
func TestStoredRBACOfNoKnownAgeIsRefused(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		seedStored(t, db, time.Now(), time.Time{})
		if _, err := runStored(t, "report", db, 0); err == nil || !strings.Contains(err.Error(), `holds no stored RBAC of cluster "fixture": run its collector with --publish-snapshot`) {
			t.Errorf("no stored RBAC: %v", err)
		}
		seedStored(t, db, time.Now(), time.Now().Add(time.Hour))
		if _, err := runStored(t, "report", db, 0, "--max-rbac-age", "1000h"); err == nil || !strings.Contains(err.Error(), "after the database's own time, so its age is not known") {
			t.Errorf("RBAC dated in an hour: %v", err)
		}
	})
}

// RBAC checked 10 seconds ago beside a log that ended a day ago is fresh
// enough to read and too new for the log: the report is held, also on a
// machine whose clock stands at the log's end.
func TestStoredRBACNewerThanTheLogHoldsTheReport(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		read := time.Now().Add(-10 * time.Second)
		end := read.Add(-24 * time.Hour)
		seedStored(t, db, end, read)
		why := "The audit log ends at " + report.Stamp(end) + ", 24h before RBAC was read"
		for _, skew := range []time.Duration{0, -24 * time.Hour} {
			out, err := runStored(t, "report", db, skew, "--max-rbac-age", "1m")
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			if len(r.Warnings) == 0 || !strings.HasPrefix(r.Warnings[0], why) {
				t.Errorf("clock off by %v: warnings %q, want first %q", skew, r.Warnings, why)
			}
			if count, _ := verdicts(r); count[rbac.Unused]+count[rbac.Redundant] > 0 || len(r.RemovableBindings) > 0 {
				t.Errorf("clock off by %v: verdicts %v, removable %v; want nothing proposed", skew, count, r.RemovableBindings)
			}
			if out, err = runStored(t, "generate", db, skew); err != nil {
				t.Fatal(err)
			}
			var ps report.Plans
			if err := json.Unmarshal([]byte(out), &ps); err != nil {
				t.Fatal(err)
			}
			if len(ps.Plans) == 0 {
				t.Errorf("generate, clock off by %v: no plan says why", skew)
			}
			for _, p := range ps.Plans {
				if !strings.HasPrefix(p.Skipped, why) || len(p.Dropped)+len(p.Narrowed) > 0 {
					t.Errorf("generate, clock off by %v: %s skipped %q, dropped %v, narrowed %v", skew, p.Subject, p.Skipped, p.Dropped, p.Narrowed)
				}
			}
		}
	})
}

// Flags that the RBAC's place gives no meaning are refused, not dropped.
func TestRBACFlags(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	seedStored(t, db, time.Now(), time.Now())
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--rbac", "file"}, "--rbac must be live or stored"},
		{[]string{"--max-rbac-age", "1h"}, "--max-rbac-age does not apply to --rbac live"},
		{[]string{"--rbac", "live", "--snapshot-file", fixtureSnapshot}, "--snapshot-file does not apply to --rbac live"},
		{[]string{"--rbac", "stored", "--snapshot-file", fixtureSnapshot}, "--snapshot-file does not apply to --rbac stored"},
		{[]string{"--rbac", "stored", "--kubeconfig", "x"}, "--kubeconfig does not apply to --rbac stored"},
		{[]string{"--rbac", "stored", "--context", "x"}, "--context does not apply to --rbac stored"},
		{[]string{"--rbac", "stored", "--max-rbac-age", "0s"}, "--max-rbac-age must be positive"},
	} {
		args := append([]string{"--db", db, "--cluster", "fixture"}, tc.args...)
		var out bytes.Buffer
		if err := runReport(context.Background(), args, &out); err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() > 0 {
			t.Errorf("report %q: %v, want %q", tc.args, err, tc.want)
		}
		if err := runGenerate(context.Background(), append(args, "--all"), &out); err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() > 0 {
			t.Errorf("generate %q: %v, want %q", tc.args, err, tc.want)
		}
	}
}

// serve --all-clusters needs no route to a cluster: it lists what the
// database holds and serves each cluster by its stored RBAC, or holds its view
// when that is older than --max-rbac-age.
func TestServeAllClusters(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
		seedStored(t, db, time.Now(), time.Now())
		for _, c := range []struct {
			args []string
			held bool
		}{{nil, false}, {[]string{"--max-rbac-age", "1ns"}, true}} {
			addr, _, what, stop := startServe(t, append([]string{"--all-clusters", "--db", db, "--listen", "127.0.0.1:0", "--health-listen", ""}, c.args...)...)
			if what != "auth none, exceptions writable" {
				t.Errorf("serve says it serves with %q", what)
			}
			var list struct {
				Clusters []struct {
					Name string
					Held any
				}
				All bool
			}
			code, body := get(t, "http://"+addr+"/api/v1/clusters", nil)
			if err := json.Unmarshal([]byte(body), &list); err != nil || code != http.StatusOK || !list.All || len(list.Clusters) != 1 ||
				list.Clusters[0].Name != "fixture" || (list.Clusters[0].Held != nil) != c.held {
				t.Errorf("%q: clusters %d %s (%v)", c.args, code, body, err)
			}
			code, body = get(t, "http://"+addr+"/api/v1/view?cluster=fixture", nil)
			if code != http.StatusOK || strings.Contains(body, `"held"`) != c.held || strings.Contains(body, `"verdict":"Unused"`) == c.held {
				t.Errorf("%q: view %d, held %v, Unused %v", c.args, code, strings.Contains(body, `"held"`), strings.Contains(body, `"verdict":"Unused"`))
			}
			stop()
		}
	})
}

package kube

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// fakeAPI answers LIST requests with an empty first page that points to a
// second page holding one object. Each first page is held until want
// requests are in flight at once, or a second passes: lists read one after
// another never get there.
type fakeAPI struct {
	want    int
	mu      sync.Mutex
	waiting int
	peak    int
	all     chan struct{}
	paths   []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path+"?"+r.URL.Query().Get("continue"))
	first := r.URL.Query().Get("continue") == ""
	if first {
		f.waiting++
		f.peak = max(f.peak, f.waiting)
		if f.waiting == f.want {
			close(f.all)
		}
	}
	f.mu.Unlock()
	if first {
		select {
		case <-f.all:
		case <-time.After(time.Second):
		}
		f.mu.Lock()
		f.waiting--
		f.mu.Unlock()
	}
	kind := kindOf(r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	if first {
		fmt.Fprintf(w, `{"kind":"%sList","metadata":{"continue":"next"},"items":[]}`, kind)
		return
	}
	item := fmt.Sprintf(`{"metadata":{"name":"%s-1","namespace":"ns","managedFields":[{"manager":"m","operation":"Update","time":"2026-12-01T00:00:00Z"}]}}`, strings.ToLower(kind))
	if kind == "Pod" {
		item = `{"metadata":{"name":"web-1","namespace":"ns","ownerReferences":[{"kind":"ReplicaSet","name":"web-5d","controller":true,"apiVersion":"apps/v1","uid":"u"}]},"spec":{"serviceAccountName":"web"}}`
	}
	if kind == "ReplicaSet" {
		item = `{"metadata":{"name":"web-5d","namespace":"ns","ownerReferences":[{"kind":"Deployment","name":"web","controller":true,"apiVersion":"apps/v1","uid":"u"}]}}`
	}
	fmt.Fprintf(w, `{"kind":"%sList","metadata":{},"items":[%s]}`, kind, item)
}

func kindOf(path string) string {
	return map[string]string{"roles": "Role", "clusterroles": "ClusterRole", "rolebindings": "RoleBinding",
		"clusterrolebindings": "ClusterRoleBinding", "pods": "Pod", "replicasets": "ReplicaSet", "jobs": "Job",
		"cronjobs": "CronJob", "daemonsets": "DaemonSet", "deployments": "Deployment", "statefulsets": "StatefulSet"}[path[strings.LastIndex(path, "/")+1:]]
}

func client(t *testing.T, want int) (kubernetes.Interface, *fakeAPI) {
	t.Helper()
	f := &fakeAPI{want: want, all: make(chan struct{})}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 100, Burst: 100})
	if err != nil {
		t.Fatal(err)
	}
	return cs, f
}

// The four RBAC kinds are listed at once, each through all its pages, with
// their managedFields.
func TestLoadSnapshotListsKindsConcurrently(t *testing.T) {
	cs, f := client(t, 4)
	s, err := LoadSnapshot(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if f.peak != 4 {
		t.Errorf("%d lists in flight at most, want 4", f.peak)
	}
	if len(s.Roles) != 1 || len(s.ClusterRoles) != 1 || len(s.RoleBindings) != 1 || len(s.ClusterRoleBindings) != 1 {
		t.Errorf("snapshot: %d roles, %d cluster roles, %d bindings, %d cluster bindings; requests %v",
			len(s.Roles), len(s.ClusterRoles), len(s.RoleBindings), len(s.ClusterRoleBindings), f.paths)
		return
	}
	for _, m := range []metav1.ObjectMeta{s.Roles[0].ObjectMeta, s.ClusterRoles[0].ObjectMeta, s.RoleBindings[0].ObjectMeta, s.ClusterRoleBindings[0].ObjectMeta} {
		if len(m.ManagedFields) != 1 || m.ManagedFields[0].Time.IsZero() {
			t.Errorf("%s lost the time of its last write: %+v", m.Name, m.ManagedFields)
		}
	}
}

// The seven kinds are listed at once and still resolve owners.
func TestListWorkloadsListsConcurrently(t *testing.T) {
	cs, f := client(t, 7)
	got, err := ListWorkloads(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if f.peak != 7 {
		t.Errorf("%d lists in flight at most, want 7", f.peak)
	}
	i := slices.IndexFunc(got.Items, func(w rbac.Workload) bool { return len(w.Pods) > 0 })
	if !got.Read || got.Unlisted != nil || len(got.Items) != 5 || i < 0 || got.Items[i].Kind != "Deployment" || got.Items[i].Name != "web" || got.Items[i].ServiceAccount != "web" {
		t.Errorf("workloads %+v; requests %v", got, f.paths)
	}
}

// api answers a LIST of each kind with its items, 403 for a kind that is
// forbidden, and 404 for one that is broken.
func api(t *testing.T, items map[string]string, forbidden, broken []string) kubernetes.Interface {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plural := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		w.Header().Set("Content-Type", "application/json")
		switch {
		case slices.Contains(forbidden, plural):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,"message":"%s is forbidden"}`, plural)
		case slices.Contains(broken, plural):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"%s is broken"}`, plural)
		default:
			fmt.Fprintf(w, `{"kind":"%sList","metadata":{},"items":[%s]}`, kindOf(r.URL.Path), items[plural])
		}
	}))
	t.Cleanup(srv.Close)
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 100, Burst: 100})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

var workloadItems = map[string]string{
	"pods": `
		{"metadata":{"name":"web-5d-x","namespace":"demo","ownerReferences":[{"kind":"ReplicaSet","name":"web-5d","controller":true,"apiVersion":"apps/v1","uid":"u"}]},
		 "spec":{"serviceAccountName":"web"},"status":{"phase":"Running","startTime":"2026-12-02T10:00:00Z"}},
		{"metadata":{"name":"web-5d-y","namespace":"demo","ownerReferences":[{"kind":"ReplicaSet","name":"web-5d","controller":true,"apiVersion":"apps/v1","uid":"u"}]},
		 "spec":{"serviceAccountName":"web"},"status":{"phase":"Running","startTime":"2026-12-05T10:00:00Z"}},
		{"metadata":{"name":"nightly-1-z","namespace":"demo","ownerReferences":[{"kind":"Job","name":"nightly-1","controller":true,"apiVersion":"batch/v1","uid":"u"}]},
		 "spec":{"serviceAccountName":"nightly"},"status":{"phase":"Succeeded","startTime":"2026-12-05T03:00:00Z"}},
		{"metadata":{"name":"new","namespace":"demo","creationTimestamp":"2026-12-06T00:00:00Z"},"spec":{"serviceAccountName":"new"},"status":{"phase":"Pending"}}`,
	"replicasets": `{"metadata":{"name":"web-5d","namespace":"demo","ownerReferences":[{"kind":"Deployment","name":"web","controller":true,"apiVersion":"apps/v1","uid":"u"}]}}`,
	"jobs": `
		{"metadata":{"name":"nightly-1","namespace":"demo","ownerReferences":[{"kind":"CronJob","name":"nightly","controller":true,"apiVersion":"batch/v1","uid":"u"}]},"spec":{"suspend":true}},
		{"metadata":{"name":"done","namespace":"demo"},"spec":{"template":{"spec":{"serviceAccountName":"done"}}}},
		{"metadata":{"name":"held","namespace":"demo"},"spec":{"suspend":true,"template":{"spec":{"serviceAccountName":"held"}}}}`,
	"cronjobs": `
		{"metadata":{"name":"nightly","namespace":"demo","creationTimestamp":"2026-11-01T00:00:00Z"},
		 "spec":{"schedule":"0 3 * * *","jobTemplate":{"spec":{"template":{"spec":{"serviceAccountName":"nightly"}}}}},"status":{"lastScheduleTime":"2026-12-05T03:00:00Z"}},
		{"metadata":{"name":"paused","namespace":"demo","creationTimestamp":"2026-11-01T00:00:00Z"},
		 "spec":{"schedule":"@monthly","suspend":true,"jobTemplate":{"spec":{"template":{"spec":{}}}}}}`,
	"daemonsets":   `{"metadata":{"name":"agent","namespace":"demo"},"spec":{"template":{"spec":{"serviceAccountName":"agent"}}},"status":{"desiredNumberScheduled":3}}`,
	"deployments":  `{"metadata":{"name":"web","namespace":"demo"},"spec":{"replicas":2,"template":{"spec":{"serviceAccountName":"web"}}}}`,
	"statefulsets": `{"metadata":{"name":"db","namespace":"demo"},"spec":{"replicas":0,"template":{"spec":{"serviceAccountName":"db"}}}}`,
}

// A workload is described by its own object and by its pods, and is there
// without pods too. A finished pod does not count as started.
func TestListWorkloadsReadsEachKind(t *testing.T) {
	got, err := ListWorkloads(context.Background(), api(t, workloadItems, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	none := []string{}
	want := rbac.Workloads{Read: true, Items: []rbac.Workload{
		{Namespace: "demo", Kind: "CronJob", Name: "nightly", ServiceAccount: "nightly", Pods: []string{"nightly-1-z"},
			Schedule: "0 3 * * *", Created: at("2026-11-01T00:00:00Z"), LastRun: at("2026-12-05T03:00:00Z")},
		{Namespace: "demo", Kind: "CronJob", Name: "paused", ServiceAccount: "default", Pods: none, Suspended: true, Schedule: "@monthly", Created: at("2026-11-01T00:00:00Z")},
		{Namespace: "demo", Kind: "DaemonSet", Name: "agent", ServiceAccount: "agent", Pods: none, Replicas: new(int32(3))},
		{Namespace: "demo", Kind: "Deployment", Name: "web", ServiceAccount: "web", Pods: []string{"web-5d-x", "web-5d-y"}, Started: at("2026-12-05T10:00:00Z"), Replicas: new(int32(2))},
		{Namespace: "demo", Kind: "Job", Name: "held", ServiceAccount: "held", Pods: none, Suspended: true},
		{Namespace: "demo", Kind: "Pod", Name: "new", ServiceAccount: "new", Pods: []string{"new"}, Started: at("2026-12-06T00:00:00Z")},
		{Namespace: "demo", Kind: "StatefulSet", Name: "db", ServiceAccount: "db", Pods: none, Replicas: new(int32(0))},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
}

// A login gets what its role allows, and the kinds it may not list are named.
// Any other failure is one.
func TestListWorkloadsWithoutSomePermissions(t *testing.T) {
	got, err := ListWorkloads(context.Background(), api(t, workloadItems, []string{"deployments", "cronjobs"}, nil))
	if err != nil || !got.Read || !slices.Equal(got.Unlisted, []string{"cronjobs", "deployments"}) || !slices.Equal(got.Listed(), []string{"daemonsets", "statefulsets", "jobs", "pods", "replicasets"}) || !got.PodsRead() {
		t.Fatalf("%v, %+v", err, got)
	}
	for _, w := range got.Items {
		if w.Schedule != "" || w.Kind == "Deployment" && (w.Replicas != nil || len(w.Pods) != 2) {
			t.Errorf("a workload known by its pods alone: %+v", w)
		}
	}
	// Without one of these no pod leads to its workload. The rest is known, as
	// to the default ClusterRole of the chart.
	for _, kind := range rbac.PodKinds {
		got, err := ListWorkloads(context.Background(), api(t, workloadItems, []string{kind}, nil))
		if err != nil || !got.Read || got.PodsRead() || !slices.Equal(got.Unlisted, []string{kind}) {
			t.Errorf("%s forbidden: %v, %+v", kind, err, got)
		}
		names := map[string]bool{}
		for _, w := range got.Items {
			names[w.Name] = true
			if len(w.Pods) > 0 || !w.Started.IsZero() {
				t.Errorf("%s forbidden: %+v has pods", kind, w)
			}
		}
		if want := map[string]bool{"nightly": true, "paused": true, "agent": true, "web": true, "db": true, "held": true}; kind != "jobs" && !maps.Equal(names, want) {
			t.Errorf("%s forbidden: workloads %v, want %v", kind, names, want)
		}
	}
	if got, err := ListWorkloads(context.Background(), api(t, workloadItems, append([]string{"pods"}, rbac.WorkloadKinds...), nil)); err == nil || got.Read || !strings.HasPrefix(err.Error(), "list ") {
		t.Errorf("nothing to go by: %v, %+v", err, got)
	}
	if got, err := ListWorkloads(context.Background(), api(t, workloadItems, nil, []string{"cronjobs"})); err == nil || got.Read {
		t.Errorf("cronjobs broken: %v, %+v", err, got)
	}
}

// One failed list fails the read and names the kind.
func TestLoadSnapshotNamesTheFailedKind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/clusterrolebindings") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,"message":"clusterrolebindings is forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"kind":"%sList","metadata":{},"items":[]}`, kindOf(r.URL.Path))
	}))
	defer srv.Close()
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSnapshot(context.Background(), cs); err == nil || !strings.HasPrefix(err.Error(), "list clusterrolebindings: ") {
		t.Fatalf("error %v", err)
	}
}

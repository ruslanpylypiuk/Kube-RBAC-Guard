package kube

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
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
		"clusterrolebindings": "ClusterRoleBinding", "pods": "Pod", "replicasets": "ReplicaSet", "jobs": "Job"}[path[strings.LastIndex(path, "/")+1:]]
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

// Pods, ReplicaSets and Jobs are listed at once and still resolve owners.
func TestListWorkloadsListsConcurrently(t *testing.T) {
	cs, f := client(t, 3)
	got, err := ListWorkloads(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if f.peak != 3 {
		t.Errorf("%d lists in flight at most, want 3", f.peak)
	}
	if len(got) != 1 || got[0].Kind != "Deployment" || got[0].Name != "web" || got[0].ServiceAccount != "web" {
		t.Errorf("workloads %+v; requests %v", got, f.paths)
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

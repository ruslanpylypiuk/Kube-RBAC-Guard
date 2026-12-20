package collect

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
)

func clusterAdmin(uid string) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "cluster-admin", UID: types.UID(uid)}}
}

// A collector sends the identity of the cluster whose RBAC it reads, and
// one that reads another cluster's RBAC into the same window stops, names
// both, and leaves the window as it was.
func TestCollectorSendsTheClusterIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, stream(8))
	st := openStore(t, dir)
	run := func(cfg Config) error {
		src := &source.File{Path: path}
		cfg.Cluster, cfg.SourceID, cfg.FlushInterval = "kind", src.ID(), time.Hour
		return New(cfg, st).Run(context.Background(), src)
	}
	of := func(uid string) func(context.Context) (rbac.Snapshot, error) {
		return func(ctx context.Context) (rbac.Snapshot, error) {
			return kube.LoadSnapshot(ctx, fake.NewClientset(clusterAdmin(uid)))
		}
	}

	if err := run(Config{Snapshot: of("uid-a"), Identity: kube.Identity}); err != nil {
		t.Fatal(err)
	}
	usage, w := result(t, st)
	if w.ClusterUID != "uid-a" {
		t.Fatalf("window owner %q, want uid-a", w.ClusterUID)
	}

	appendFile(t, path, stream(4))
	err := run(Config{Snapshot: of("uid-b"), Identity: kube.Identity})
	if err == nil || !strings.Contains(err.Error(), "uid-a") || !strings.Contains(err.Error(), "uid-b") {
		t.Fatalf("collector of another cluster: %v, want a refusal naming both identities", err)
	}
	if gotU, gotW := result(t, st); !reflect.DeepEqual(gotU, usage) || !reflect.DeepEqual(gotW, w) {
		t.Fatalf("the refused collector changed the store")
	}

	// The identity it is given stands for the one its snapshot holds.
	if err := run(Config{Snapshot: of("uid-b"), Identity: kube.Identity, ClusterUID: "uid-a"}); err != nil {
		t.Fatalf("collector given the stored identity: %v", err)
	}
}

// Reading the identity adds no request to the API server at start.
func TestCollectorStartListsRBACOnly(t *testing.T) {
	cs := fake.NewClientset(clusterAdmin("uid-a"))
	cfg := Config{Cluster: "kind", SourceID: "test", FlushInterval: time.Hour, Identity: kube.Identity,
		Snapshot: func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) }}
	if err := New(cfg, openStore(t, t.TempDir())).Run(context.Background(), replay{}); err != nil {
		t.Fatal(err)
	}
	var requests []string
	for _, a := range cs.Actions() {
		requests = append(requests, a.GetVerb()+" "+a.GetResource().Resource)
	}
	if len(requests) != 4 {
		t.Errorf("requests at start %v, want the 4 lists of RBAC", requests)
	}
}

package kube

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"golang.org/x/sync/errgroup"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Workload is the top owner of a set of pods and the ServiceAccount they run as.
type Workload struct {
	Namespace      string   `json:"namespace"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	ServiceAccount string   `json:"serviceAccount"`
	Pods           []string `json:"pods"`
}

// Pod is the part of a pod that workload resolution needs.
type Pod struct {
	Namespace, Name, ServiceAccount string
	Owner                           Owner
}

// Owner is an object's controller, in the object's namespace. The zero Owner
// means the object has none.
type Owner struct{ Kind, Name string }

// Object names a namespaced object.
type Object struct{ Kind, Namespace, Name string }

// Controller returns the owner reference marked as controller.
func Controller(refs []metav1.OwnerReference) Owner {
	for _, r := range refs {
		if r.Controller != nil && *r.Controller {
			return Owner{Kind: r.Kind, Name: r.Name}
		}
	}
	return Owner{}
}

// ResolveWorkloads groups pods by their top owner: Pod -> ReplicaSet ->
// Deployment, Pod -> Job -> CronJob, or the pod's own controller (DaemonSet,
// StatefulSet, or any other). owners maps each ReplicaSet and Job to its
// controller; one that is missing or has none is itself the top owner. A pod
// without a controller, or a static pod (owned by its Node), is its own
// workload. Pods of one owner that run as different ServiceAccounts, as during
// a rollout that changes it, form one workload per ServiceAccount.
func ResolveWorkloads(pods []Pod, owners map[Object]Owner) []Workload {
	type key struct{ namespace, kind, name, sa string }
	byKey := map[key]*Workload{}
	for _, p := range pods {
		top := p.Owner
		switch top.Kind {
		case "", "Node":
			top = Owner{Kind: "Pod", Name: p.Name}
		case "ReplicaSet", "Job":
			if o := owners[Object{Kind: top.Kind, Namespace: p.Namespace, Name: top.Name}]; o != (Owner{}) {
				top = o
			}
		}
		k := key{p.Namespace, top.Kind, top.Name, p.ServiceAccount}
		w := byKey[k]
		if w == nil {
			w = &Workload{Namespace: p.Namespace, Kind: top.Kind, Name: top.Name, ServiceAccount: p.ServiceAccount}
			byKey[k] = w
		}
		w.Pods = append(w.Pods, p.Name)
	}
	out := make([]Workload, 0, len(byKey))
	for _, w := range byKey {
		slices.Sort(w.Pods)
		out = append(out, *w)
	}
	slices.SortFunc(out, func(a, b Workload) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.ServiceAccount, b.ServiceAccount))
	})
	return out
}

// ListWorkloads lists pods, ReplicaSets and Jobs in all namespaces, the
// three at once, and resolves the pods' workloads. Each page is reduced to
// owners and names before the next is read, so memory follows the page
// size, not the cluster.
func ListWorkloads(ctx context.Context, cs kubernetes.Interface) ([]Workload, error) {
	var pods []Pod
	replicaSets, jobs := map[Object]Owner{}, map[Object]Owner{}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return pages(ctx, "pods", cs.CoreV1().Pods("").List, func(l *corev1.PodList) string {
			for _, p := range l.Items {
				pods = append(pods, Pod{Namespace: p.Namespace, Name: p.Name, ServiceAccount: p.Spec.ServiceAccountName,
					Owner: Controller(p.OwnerReferences)})
			}
			return l.Continue
		})
	})
	g.Go(func() error {
		return pages(ctx, "replicasets", cs.AppsV1().ReplicaSets("").List, func(l *appsv1.ReplicaSetList) string {
			for _, rs := range l.Items {
				replicaSets[Object{Kind: "ReplicaSet", Namespace: rs.Namespace, Name: rs.Name}] = Controller(rs.OwnerReferences)
			}
			return l.Continue
		})
	})
	g.Go(func() error {
		return pages(ctx, "jobs", cs.BatchV1().Jobs("").List, func(l *batchv1.JobList) string {
			for _, j := range l.Items {
				jobs[Object{Kind: "Job", Namespace: j.Namespace, Name: j.Name}] = Controller(j.OwnerReferences)
			}
			return l.Continue
		})
	})
	if err := g.Wait(); err != nil {
		return nil, err
	}
	maps.Copy(replicaSets, jobs)
	return ResolveWorkloads(pods, replicaSets), nil
}

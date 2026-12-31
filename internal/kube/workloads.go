package kube

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Pod is the part of a pod that workload resolution needs.
type Pod struct {
	Namespace, Name, ServiceAccount string
	Owner                           Owner
	// Started is zero for a pod that has finished.
	Started time.Time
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
//
// declared are the workloads as their own objects describe them, without pods.
// Each is in the result with the pods of its ServiceAccount, if it has any.
func ResolveWorkloads(pods []Pod, owners map[Object]Owner, declared []rbac.Workload) []rbac.Workload {
	type key struct{ namespace, kind, name, sa string }
	byKey := make(map[key]*rbac.Workload, len(declared))
	for _, w := range declared {
		w.Pods = []string{}
		byKey[key{w.Namespace, w.Kind, w.Name, w.ServiceAccount}] = &w
	}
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
			w = &rbac.Workload{Namespace: p.Namespace, Kind: top.Kind, Name: top.Name, ServiceAccount: p.ServiceAccount}
			byKey[k] = w
		}
		w.Pods = append(w.Pods, p.Name)
		if p.Started.After(w.Started) {
			w.Started = p.Started
		}
	}
	out := make([]rbac.Workload, 0, len(byKey))
	for _, w := range byKey {
		slices.Sort(w.Pods)
		out = append(out, *w)
	}
	slices.SortFunc(out, func(a, b rbac.Workload) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.ServiceAccount, b.ServiceAccount))
	})
	return out
}

// ListWorkloads lists rbac.PodKinds and rbac.WorkloadKinds in all namespaces,
// all at once, and resolves the workloads. Each page is reduced to owners and
// names before the next is read, so memory follows the page size, not the
// cluster.
//
// A login that may not list some kinds gets the rest, and the result names
// them. The pods are of use only with all of rbac.PodKinds. Nothing to go by,
// and any other failure, is an error.
func ListWorkloads(ctx context.Context, cs kubernetes.Interface) (rbac.Workloads, error) {
	var pods []Pod
	owners, jobs := map[Object]Owner{}, map[Object]Owner{}
	var mu sync.Mutex // of the three below
	var declared []rbac.Workload
	var unlisted []string
	var forbidden error
	add := func(w rbac.Workload) {
		mu.Lock()
		defer mu.Unlock()
		declared = append(declared, w)
	}
	g, ctx := errgroup.WithContext(ctx)
	list := func(kind string, list func() error) {
		g.Go(func() error {
			err := list()
			if !apierrors.IsForbidden(err) {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			unlisted, forbidden = append(unlisted, kind), err
			return nil
		})
	}
	list("pods", func() error {
		return pages(ctx, "pods", cs.CoreV1().Pods("").List, func(l *corev1.PodList) string {
			for _, p := range l.Items {
				pods = append(pods, Pod{Namespace: p.Namespace, Name: p.Name, ServiceAccount: p.Spec.ServiceAccountName,
					Owner: Controller(p.OwnerReferences), Started: started(p)})
			}
			return l.Continue
		})
	})
	list("replicasets", func() error {
		return pages(ctx, "replicasets", cs.AppsV1().ReplicaSets("").List, func(l *appsv1.ReplicaSetList) string {
			for _, rs := range l.Items {
				owners[Object{Kind: "ReplicaSet", Namespace: rs.Namespace, Name: rs.Name}] = Controller(rs.OwnerReferences)
			}
			return l.Continue
		})
	})
	list("jobs", func() error {
		return pages(ctx, "jobs", cs.BatchV1().Jobs("").List, func(l *batchv1.JobList) string {
			for _, j := range l.Items {
				owner := Controller(j.OwnerReferences)
				jobs[Object{Kind: "Job", Namespace: j.Namespace, Name: j.Name}] = owner
				if owner == (Owner{}) && j.Spec.Suspend != nil && *j.Spec.Suspend {
					w := declare("Job", j.ObjectMeta, j.Spec.Template)
					w.Suspended = true
					add(w)
				}
			}
			return l.Continue
		})
	})

	list("cronjobs", func() error {
		return pages(ctx, "cronjobs", cs.BatchV1().CronJobs("").List, func(l *batchv1.CronJobList) string {
			for _, c := range l.Items {
				w := declare("CronJob", c.ObjectMeta, c.Spec.JobTemplate.Spec.Template)
				w.Suspended = c.Spec.Suspend != nil && *c.Spec.Suspend
				w.Schedule, w.Created = c.Spec.Schedule, c.CreationTimestamp.UTC()
				if t := c.Status.LastScheduleTime; t != nil {
					w.LastRun = t.UTC()
				}
				add(w)
			}
			return l.Continue
		})
	})
	list("daemonsets", func() error {
		return pages(ctx, "daemonsets", cs.AppsV1().DaemonSets("").List, func(l *appsv1.DaemonSetList) string {
			for _, d := range l.Items {
				w := declare("DaemonSet", d.ObjectMeta, d.Spec.Template)
				w.Replicas = new(d.Status.DesiredNumberScheduled)
				add(w)
			}
			return l.Continue
		})
	})
	list("deployments", func() error {
		return pages(ctx, "deployments", cs.AppsV1().Deployments("").List, func(l *appsv1.DeploymentList) string {
			for _, d := range l.Items {
				w := declare("Deployment", d.ObjectMeta, d.Spec.Template)
				w.Replicas = d.Spec.Replicas
				add(w)
			}
			return l.Continue
		})
	})
	list("statefulsets", func() error {
		return pages(ctx, "statefulsets", cs.AppsV1().StatefulSets("").List, func(l *appsv1.StatefulSetList) string {
			for _, s := range l.Items {
				w := declare("StatefulSet", s.ObjectMeta, s.Spec.Template)
				w.Replicas = s.Spec.Replicas
				add(w)
			}
			return l.Continue
		})
	})
	if err := g.Wait(); err != nil {
		return rbac.Workloads{}, err
	}
	slices.Sort(unlisted)
	out := rbac.Workloads{Read: true, Unlisted: unlisted}
	if !out.PodsRead() {
		if !slices.ContainsFunc(rbac.WorkloadKinds, func(k string) bool { return !slices.Contains(unlisted, k) }) {
			return rbac.Workloads{}, forbidden
		}
		pods = nil
	}
	maps.Copy(owners, jobs)
	out.Items = ResolveWorkloads(pods, owners, declared)
	return out, nil
}

// declare is a workload as its own object describes it.
func declare(kind string, m metav1.ObjectMeta, t corev1.PodTemplateSpec) rbac.Workload {
	return rbac.Workload{Namespace: m.Namespace, Kind: kind, Name: m.Name, ServiceAccount: cmp.Or(t.Spec.ServiceAccountName, "default")}
}

// started is when p started, or was created if its node has not taken it yet.
// It is zero once p has finished.
func started(p corev1.Pod) time.Time {
	switch {
	case p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed:
		return time.Time{}
	case p.Status.StartTime != nil:
		return p.Status.StartTime.UTC()
	}
	return p.CreationTimestamp.UTC()
}

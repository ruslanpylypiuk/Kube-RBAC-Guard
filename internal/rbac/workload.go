package rbac

import (
	"slices"
	"time"
)

// The kinds that say which workloads there are, named as `kubectl get` takes
// them. PodKinds are the pods and what leads from one to its workload.
// WorkloadKinds are those whose own objects say more of a workload than its
// pods do.
var (
	PodKinds      = []string{"jobs", "pods", "replicasets"}
	WorkloadKinds = []string{"cronjobs", "daemonsets", "deployments", "statefulsets"}
)

// Workload is the top owner of a set of pods, or one that has none now, and
// the ServiceAccount they run as.
type Workload struct {
	Namespace      string   `json:"namespace"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	ServiceAccount string   `json:"serviceAccount"`
	Pods           []string `json:"pods"`
	// Started is when the newest of the pods that have not finished started.
	// It is zero when none runs.
	Started time.Time `json:"started,omitzero"`
	// Replicas is how many pods a Deployment, a StatefulSet or a DaemonSet asks
	// for, or nil when that is not known.
	Replicas *int32 `json:"replicas,omitempty"`
	// Suspended is set for a CronJob, or a Job without an owner, that
	// starts no pods.
	Suspended bool `json:"suspended,omitempty"`
	// Schedule, Created and LastRun are a CronJob's. Schedule is empty when the
	// CronJob itself was not listed, and LastRun is zero when it never ran.
	Schedule string    `json:"schedule,omitempty"`
	Created  time.Time `json:"created,omitzero"`
	LastRun  time.Time `json:"lastRun,omitzero"`
}

func (w Workload) String() string { return w.Kind + " " + w.Namespace + "/" + w.Name }

// Account is the ServiceAccount w runs as.
func (w Workload) Account() Subject {
	return Subject{Kind: KindServiceAccount, Namespace: w.Namespace, Name: w.ServiceAccount}
}

// Workloads are what one reading of a cluster's workloads found. The zero
// Workloads are those of a cluster whose workloads were not read.
type Workloads struct {
	Read  bool
	Items []Workload
	// Unlisted are the kinds that could not be listed. Items has a workload of
	// one of WorkloadKinds then only for its pods, and without its own fields.
	// Without one of PodKinds it has no pods.
	Unlisted []string
}

// Listed are the kinds that were listed.
func (w Workloads) Listed() []string {
	if !w.Read {
		return nil
	}
	return slices.DeleteFunc(slices.Concat(WorkloadKinds, PodKinds), func(k string) bool { return slices.Contains(w.Unlisted, k) })
}

// PodsRead reports whether Items has the pods.
func (w Workloads) PodsRead() bool {
	return w.Read && !slices.ContainsFunc(PodKinds, func(k string) bool { return slices.Contains(w.Unlisted, k) })
}

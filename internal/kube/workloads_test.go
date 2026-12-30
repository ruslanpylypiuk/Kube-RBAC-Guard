package kube

import (
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func TestController(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name string
		refs []metav1.OwnerReference
		want Owner
	}{
		{"none", nil, Owner{}},
		{"only non-controller owners", []metav1.OwnerReference{{Kind: "ConfigMap", Name: "c"}, {Kind: "Foo", Name: "f", Controller: &no}}, Owner{}},
		{"controller among others", []metav1.OwnerReference{{Kind: "ConfigMap", Name: "c"}, {Kind: "ReplicaSet", Name: "web-7d9", Controller: &yes}},
			Owner{Kind: "ReplicaSet", Name: "web-7d9"}},
	}
	for _, c := range cases {
		if got := Controller(c.refs); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestResolveWorkloads(t *testing.T) {
	pod := func(ns, name, sa string, kind, owner string) Pod {
		return Pod{Namespace: ns, Name: name, ServiceAccount: sa, Owner: Owner{Kind: kind, Name: owner}}
	}
	owners := map[Object]Owner{
		{Kind: "ReplicaSet", Namespace: "kube-system", Name: "traefik-5d4"}: {Kind: "Deployment", Name: "traefik"},
		{Kind: "ReplicaSet", Namespace: "kube-system", Name: "traefik-77a"}: {Kind: "Deployment", Name: "traefik"},
		{Kind: "ReplicaSet", Namespace: "app", Name: "bare"}:                {},
		{Kind: "ReplicaSet", Namespace: "app", Name: "rollout-1"}:           {Kind: "Rollout", Name: "canary"},
		{Kind: "Job", Namespace: "app", Name: "backup-29000"}:               {Kind: "CronJob", Name: "backup"},
		{Kind: "Job", Namespace: "app", Name: "migrate"}:                    {},
		// Same name as a ReplicaSet in another namespace: never crosses namespaces.
		{Kind: "ReplicaSet", Namespace: "other", Name: "bare"}: {Kind: "Deployment", Name: "wrong"},
	}
	cases := []struct {
		name string
		pods []Pod
		want []rbac.Workload
	}{
		{"Pod -> ReplicaSet -> Deployment, across ReplicaSets of one rollout",
			[]Pod{pod("kube-system", "traefik-77a-x", "traefik", "ReplicaSet", "traefik-77a"),
				pod("kube-system", "traefik-5d4-a", "traefik", "ReplicaSet", "traefik-5d4")},
			[]rbac.Workload{{Namespace: "kube-system", Kind: "Deployment", Name: "traefik", ServiceAccount: "traefik",
				Pods: []string{"traefik-5d4-a", "traefik-77a-x"}}}},
		{"Pod -> Job -> CronJob",
			[]Pod{pod("app", "backup-29000-q", "backup", "Job", "backup-29000")},
			[]rbac.Workload{{Namespace: "app", Kind: "CronJob", Name: "backup", ServiceAccount: "backup", Pods: []string{"backup-29000-q"}}}},
		{"Job without a CronJob",
			[]Pod{pod("app", "migrate-z", "default", "Job", "migrate")},
			[]rbac.Workload{{Namespace: "app", Kind: "Job", Name: "migrate", ServiceAccount: "default", Pods: []string{"migrate-z"}}}},
		{"DaemonSet and StatefulSet own their pods directly",
			[]Pod{pod("kube-system", "svclb-a", "svclb", "DaemonSet", "svclb"), pod("db", "pg-0", "pg", "StatefulSet", "pg"),
				pod("db", "pg-1", "pg", "StatefulSet", "pg")},
			[]rbac.Workload{
				{Namespace: "db", Kind: "StatefulSet", Name: "pg", ServiceAccount: "pg", Pods: []string{"pg-0", "pg-1"}},
				{Namespace: "kube-system", Kind: "DaemonSet", Name: "svclb", ServiceAccount: "svclb", Pods: []string{"svclb-a"}}}},
		{"ownerless pod and static pod are their own workloads",
			[]Pod{pod("demo", "target", "default", "", ""), pod("kube-system", "kube-apiserver-n1", "", "Node", "n1")},
			[]rbac.Workload{
				{Namespace: "demo", Kind: "Pod", Name: "target", ServiceAccount: "default", Pods: []string{"target"}},
				{Namespace: "kube-system", Kind: "Pod", Name: "kube-apiserver-n1", Pods: []string{"kube-apiserver-n1"}}}},
		{"ReplicaSet without a controller, or not listed, is the top owner",
			[]Pod{pod("app", "bare-1", "default", "ReplicaSet", "bare"), pod("app", "gone-1", "default", "ReplicaSet", "gone")},
			[]rbac.Workload{
				{Namespace: "app", Kind: "ReplicaSet", Name: "bare", ServiceAccount: "default", Pods: []string{"bare-1"}},
				{Namespace: "app", Kind: "ReplicaSet", Name: "gone", ServiceAccount: "default", Pods: []string{"gone-1"}}}},
		{"another controller of a ReplicaSet is the top owner",
			[]Pod{pod("app", "rollout-1-a", "web", "ReplicaSet", "rollout-1")},
			[]rbac.Workload{{Namespace: "app", Kind: "Rollout", Name: "canary", ServiceAccount: "web", Pods: []string{"rollout-1-a"}}}},
		{"one owner, two ServiceAccounts mid-rollout",
			[]Pod{pod("kube-system", "traefik-5d4-a", "old", "ReplicaSet", "traefik-5d4"),
				pod("kube-system", "traefik-77a-b", "traefik", "ReplicaSet", "traefik-77a")},
			[]rbac.Workload{
				{Namespace: "kube-system", Kind: "Deployment", Name: "traefik", ServiceAccount: "old", Pods: []string{"traefik-5d4-a"}},
				{Namespace: "kube-system", Kind: "Deployment", Name: "traefik", ServiceAccount: "traefik", Pods: []string{"traefik-77a-b"}}}},
		{"no pods", nil, []rbac.Workload{}},
	}
	for _, c := range cases {
		if got := ResolveWorkloads(c.pods, owners, nil); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

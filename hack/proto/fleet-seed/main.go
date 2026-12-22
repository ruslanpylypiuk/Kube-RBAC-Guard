// Command fleet-seed is throwaway: it fills a SQLite store with made-up
// clusters in every state the fleet overview has to show, so its prototype
// needs no live cluster.
//
//	go run ./hack/proto/fleet-seed -db fleet.db [-extra 14]
//	kuberbacguard serve --all-clusters --db fleet.db --max-rbac-age 24h --max-audit-lag 1h
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"hash/fnv"
	"log"
	"math/rand"
	"os"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// rule is "group/resource: verb verb! verb", where ! marks a verb the log
// never shows. danger marks an app that only some clusters run.
type app struct {
	ns, kind, name string
	cluster        bool
	danger         bool
	rules          []string
}

var apps = []app{
	{ns: "payments", kind: "Deployment", name: "checkout-api", rules: []string{"/configmaps: get list watch", "/services: get list! watch!", "coordination.k8s.io/leases: get create update patch!"}},
	{ns: "payments", kind: "Deployment", name: "ledger", rules: []string{"/configmaps: get watch list!", "/pods: get! list! watch!"}},
	{ns: "payments", kind: "CronJob", name: "reconcile", rules: []string{"batch/jobs: get list create delete!", "/pods: get list watch!"}},
	{ns: "monitoring", kind: "StatefulSet", name: "prometheus", cluster: true, rules: []string{"/pods: get list watch", "/services: get! list watch", "/endpoints: get! list watch", "/nodes: get list watch", "networking.k8s.io/ingresses: get! list! watch!"}},
	{ns: "monitoring", kind: "Deployment", name: "grafana", rules: []string{"/configmaps: get list watch"}},
	{ns: "monitoring", kind: "DaemonSet", name: "node-exporter", rules: []string{"/configmaps: get"}},
	{ns: "logging", kind: "DaemonSet", name: "fluent-bit", cluster: true, rules: []string{"/pods: get list watch", "/namespaces: get list watch!"}},
	{ns: "ingress", kind: "Deployment", name: "ingress-nginx", cluster: true, rules: []string{"networking.k8s.io/ingresses: get list watch", "/services: get list watch", "/endpoints: list watch get!", "/events: create patch!"}},
	{ns: "external-dns", kind: "Deployment", name: "external-dns", cluster: true, rules: []string{"/services: get! list watch", "networking.k8s.io/ingresses: get! list watch", "/nodes: list! watch!"}},
	{ns: "search", kind: "StatefulSet", name: "opensearch", rules: []string{"/configmaps: get list!", "/pods: get list watch"}},
	{ns: "search", kind: "Deployment", name: "indexer", rules: []string{"/configmaps: get", "/persistentvolumeclaims: get! list! create! delete!"}},
	{ns: "web", kind: "Deployment", name: "storefront", rules: []string{"/configmaps: get list watch!"}},
	{ns: "web", kind: "Deployment", name: "image-proxy"},
	{ns: "ci", kind: "ServiceAccount", name: "deployer", danger: true, rules: []string{"apps/deployments: get list patch update create! delete!", "/secrets: get! list!", "/pods/exec: create! get!", "/configmaps: get create update delete!"}},
	{ns: "ci", kind: "StatefulSet", name: "runner", danger: true, rules: []string{"/pods: get list watch create delete", "/pods/exec: create get", "/secrets: get list! watch!"}},
	{ns: "backup", kind: "Deployment", name: "velero", cluster: true, danger: true, rules: []string{"/secrets: get! list! watch!", "/persistentvolumes: get list create! delete!", "/namespaces: get list", "rbac.authorization.k8s.io/clusterroles: get list bind! escalate!"}},
	{ns: "platform", kind: "Deployment", name: "operator", cluster: true, danger: true, rules: []string{"apps/deployments: get list watch update patch", "/secrets: get create! update! delete!", "rbac.authorization.k8s.io/clusterrolebindings: get! list! create! update!", "/serviceaccounts/token: create!"}},
}

type spec struct {
	name string
	apps string // name prefixes, or "all"; !name leaves one out
	// used makes every grant of the cluster used
	used bool
	// rbac is how long ago RBAC was read, log how long ago the log ended.
	rbac, log time.Duration
	noRBAC    bool
}

const day = 24 * time.Hour

var fleet = []spec{
	{name: "prod-eu-west-1", apps: "all", log: 20 * time.Second},
	{name: "prod-us-east-1", apps: "all !velero !operator !deployer", log: 35 * time.Second},
	{name: "staging-eu", apps: "all !velero !operator !deployer !runner !opensearch", log: 15 * time.Second},
	{name: "data-platform", apps: "velero operator fluent prometheus ledger", log: 40 * time.Second},
	{name: "edge-fra-01", apps: "ingress fluent grafana node-exporter storefront external", used: true, log: 10 * time.Second},
	{name: "edge-ams-02", apps: "ingress fluent grafana node-exporter storefront", used: true, log: 25 * time.Second},
	{name: "prod-ap-south-1", apps: "all !velero", rbac: 2*day + 6*time.Hour, log: 30 * time.Second},
	{name: "sandbox", apps: "deployer runner storefront image fluent", log: 5*time.Hour + 20*time.Minute},
	{name: "legacy-onprem", apps: "all !operator", rbac: 12*day + 3*time.Hour, log: 12*day + 3*time.Hour},
	{name: "ml-research", apps: "prometheus grafana", log: 50 * time.Second, noRBAC: true},
}

func main() {
	db := flag.String("db", "fleet.db", "SQLite file to write; it must not exist")
	extra := flag.Int("extra", 0, "how many more ordinary clusters to add")
	flag.Parse()
	if _, err := os.Stat(*db); err == nil {
		log.Fatalf("%s exists", *db)
	}
	regions := []string{"eu-north-1", "eu-central-1", "us-west-2", "us-east-2", "ap-northeast-1", "sa-east-1", "ca-central-1"}
	for i := range *extra {
		s := spec{name: []string{"prod", "staging", "edge"}[i%3] + "-" + regions[i%len(regions)], log: 30 * time.Second, apps: "all !velero !operator"}
		switch i % 3 {
		case 1:
			s.apps = "all !velero !operator !deployer !runner"
		case 2:
			s.apps, s.used = "ingress fluent grafana storefront", i%2 == 0
		}
		if i == 6 {
			s.rbac, s.log = 4*day, 4*day
		}
		fleet = append(fleet, s)
	}
	st, err := store.Open(*db)
	if err != nil {
		log.Fatal(err)
	}
	now := time.Now()
	for _, s := range fleet {
		if err := seed(st, s, now); err != nil {
			log.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		log.Fatal(err)
	}
	// the store dates a snapshot by the database's clock, so older ones are moved back
	raw, err := sql.Open("sqlite", "file:"+*db)
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range fleet {
		if _, err := raw.Exec(`UPDATE snapshots SET checked_at = checked_at - ?, taken_at = taken_at - ? WHERE cluster = ?`, s.rbac.Nanoseconds(), s.rbac.Nanoseconds(), s.name); err != nil {
			log.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d clusters\n", *db, len(fleet))
}

func (s spec) runs(a app) bool {
	in := false
	for _, w := range strings.Fields(s.apps) {
		out := strings.HasPrefix(w, "!")
		if w = strings.TrimPrefix(w, "!"); w == "all" || strings.HasPrefix(a.name, w) {
			in = !out
		}
	}
	return in
}

func seed(st store.Writer, s spec, now time.Time) error {
	h := fnv.New64a()
	h.Write([]byte(s.name))
	rnd := rand.New(rand.NewSource(int64(h.Sum64()))) //nolint:gosec // made-up data
	end := now.Add(-s.log)
	snap, usage, workloads := rbac.Snapshot{}, []rbac.Usage(nil), []kube.Workload(nil)
	for _, a := range append(apps, system...) {
		if a.ns != "kube-system" && !s.runs(a) {
			continue
		}
		if a.kind != "ServiceAccount" {
			workloads = append(workloads, kube.Workload{Namespace: a.ns, Kind: a.kind, Name: a.name, ServiceAccount: a.name, Pods: []string{a.name + "-0"}})
		}
		if len(a.rules) == 0 {
			continue
		}
		var rules []rbacv1.PolicyRule
		for _, line := range a.rules {
			target, verbs, _ := strings.Cut(line, ": ")
			group, resource, _ := strings.Cut(target, "/")
			r := rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}}
			for _, v := range strings.Fields(verbs) {
				v, idle := strings.CutSuffix(v, "!")
				r.Verbs = append(r.Verbs, v)
				// each cluster uses a little more than the next, so no two rings are alike
				if idle && !s.used && rnd.Intn(5) > 0 {
					continue
				}
				res, sub, _ := strings.Cut(resource, "/")
				seen := end.Add(-time.Duration(rnd.Intn(48*60)) * time.Minute)
				ns := a.ns
				if a.cluster {
					ns = "web"
				}
				if res == "nodes" || res == "namespaces" || res == "persistentvolumes" || strings.HasPrefix(res, "cluster") {
					ns = ""
				}
				usage = append(usage, rbac.Usage{AccessKey: rbac.AccessKey{Cluster: s.name, Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: a.ns, Name: a.name},
					Verb: v, APIGroup: group, Resource: res, Subresource: sub, Namespace: ns}, Count: int64(3 + rnd.Intn(4000)), FirstSeen: end.Add(-13 * day), LastSeen: seen})
			}
			rules = append(rules, r)
		}
		meta := metav1.ObjectMeta{Name: a.name, Namespace: a.ns}
		subjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: a.name, Namespace: a.ns}}
		if a.cluster {
			meta.Namespace = ""
			snap.ClusterRoles = append(snap.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: meta, Rules: rules})
			snap.ClusterRoleBindings = append(snap.ClusterRoleBindings, rbacv1.ClusterRoleBinding{ObjectMeta: meta, Subjects: subjects, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: a.name}})
			continue
		}
		snap.Roles = append(snap.Roles, rbacv1.Role{ObjectMeta: meta, Rules: rules})
		snap.RoleBindings = append(snap.RoleBindings, rbacv1.RoleBinding{ObjectMeta: meta, Subjects: subjects, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: a.name}})
	}
	ctx := context.Background()
	w := rbac.Window{Cluster: s.name, Start: end.Add(-14 * day), End: end, EventsSeen: 2_400_000, EventsCounted: 2_390_000, Sources: []string{"audit.log"}}
	if err := st.Flush(ctx, usage, w, rbac.Cursor{Source: "audit.log"}); err != nil {
		return err
	}
	if s.noRBAC {
		return nil
	}
	return st.PutSnapshot(ctx, store.Snapshot{Cluster: s.name, RBAC: snap, Workloads: workloads, WorkloadsRead: true}, "uid-"+s.name, now)
}

// system runs in every cluster; the page hides it unless asked.
var system = []app{
	{ns: "kube-system", kind: "Deployment", name: "coredns", cluster: true, rules: []string{"/services: list watch", "/pods: list! watch!", "/namespaces: list watch", "discovery.k8s.io/endpointslices: list watch"}},
	{ns: "kube-system", kind: "Deployment", name: "metrics-server", cluster: true, rules: []string{"/nodes: get list watch", "/pods: get list watch", "/configmaps: get! list! watch!"}},
}

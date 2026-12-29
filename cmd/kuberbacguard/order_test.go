package main

import (
	"context"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// Role demo/excess gains list configmaps, and demo/excess uses it, while a
// command reads RBAC from the API. The collector has stored the request by
// the time the API answers, so no command may take the permission away.
func TestGrantUsedWhileRBACIsReadIsUsed(t *testing.T) {
	snapshot := lagSnapshot(t)
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	verdict := func(t *testing.T, subjects ...report.SubjectReport) {
		t.Helper()
		if _, got := verdicts(report.Report{Subjects: subjects}); got != "Used " {
			t.Errorf("list configmaps of demo/excess reads %q, want Used", got)
		}
	}
	for cmd, check := range map[string]func(t *testing.T, flags []string){
		"report": func(t *testing.T, flags []string) {
			out, err := runJSON("report", flags[1], flags[2:]...)
			if err != nil {
				t.Fatal(err)
			}
			verdict(t, decode[report.Report](t, out).Subjects...)
		},
		"generate": func(t *testing.T, flags []string) {
			out, err := runJSON("generate", flags[1], flags[2:]...)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range decode[report.Plans](t, out).Plans {
				for _, c := range p.Dropped {
					if p.Subject == excess && c.Permission.Resource == "configmaps" {
						t.Errorf("generate drops %s %s of %s", c.Permission.Verb, c.Permission.Resource, c.Role)
					}
				}
			}
		},
		"mcp": func(t *testing.T, flags []string) {
			sr, _ := askMCP(t, append(flags, "--cluster", "fixture")...).explained("", excess.String())
			sr.Subject = excess
			verdict(t, sr)
		},
	} {
		t.Run(cmd, func(t *testing.T) {
			eachStore(t, func(t *testing.T, db string) {
				seedStored(t, db, time.Now(), time.Time{})
				reads := 0
				loadSnapshot = func(ctx context.Context, _ kubernetes.Interface) (rbac.Snapshot, error) {
					reads++
					w, err := store.Open(db)
					if err != nil {
						return rbac.Snapshot{}, err
					}
					defer w.Close()
					at := time.Now()
					list := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "fixture", Subject: excess, Verb: "list", Resource: "configmaps", Namespace: "demo"},
						Count: 1, FirstSeen: at, LastSeen: at}
					if err := w.Flush(ctx, []rbac.Usage{list}, rbactest.Heard(rbac.Window{Cluster: "fixture", ClusterUID: "uid-a", Start: at, End: at, EventsSeen: 1, EventsCounted: 1}),
						rbac.Cursor{Source: "webhook"}); err != nil {
						return rbac.Snapshot{}, err
					}
					return kube.ReadSnapshotFile(snapshot)
				}
				t.Cleanup(func() { loadSnapshot = kube.LoadSnapshot })
				check(t, []string{"--db", db, "--kubeconfig", writeFile(t, "kubeconfig", fakeKubeconfig)})
				if reads != 1 {
					t.Errorf("RBAC was read %d times, want once", reads)
				}
			})
		})
	}
}

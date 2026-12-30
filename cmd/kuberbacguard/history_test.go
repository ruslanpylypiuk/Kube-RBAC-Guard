package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// grownSnapshot is the fixture after Role demo/excess gained "patch pods",
// with the managedFields time it had.
func grownSnapshot(t *testing.T) rbac.Snapshot {
	t.Helper()
	s, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range s.Roles {
		if r.Namespace == "demo" && r.Name == "excess" {
			s.Roles[i].Rules[0].Verbs = append(slices.Clone(r.Rules[0].Verbs), "patch")
			return s
		}
	}
	t.Fatal("the fixture has no Role demo/excess")
	return s
}

// seedGrown stores the fixture's RBAC as read 10 minutes ago, and then as it is
// with one permission more. It returns when that was first read.
func seedGrown(t *testing.T, db string) time.Time {
	t.Helper()
	at := time.Now()
	seedStored(t, db, at, at.Add(-10*time.Minute))
	w, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	o := w.Observe(t.Context(), store.RBACRead{Snapshot: store.Snapshot{Cluster: "fixture", RBAC: grownSnapshot(t), Workloads: rbac.Workloads{Read: true}}, ClusterUID: "uid-a",
		Began: at, Gap: time.Hour, Publish: true})
	if err := errors.Join(o.History, o.Snapshot); err != nil {
		t.Fatal(err)
	}
	r, err := store.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, _, _, err := r.History(t.Context(), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	return h.CheckedAt
}

func ofPod(r report.Report, verb string) (p rbac.Permission) {
	for _, s := range r.Subjects {
		for _, b := range s.Bindings {
			if s.Subject.Name != "excess" || b.Role.String() != "Role demo/excess" {
				continue
			}
			for _, f := range b.Rules {
				for _, q := range f.Permissions {
					if q.Verb == verb && q.Resource == "pods" {
						p = q
					}
				}
			}
		}
	}
	return p
}

// A permission whose role keeps its old managedFields time is dated by the
// collector's read, also on a machine whose clock is a day off, and generate
// keeps it. The other permissions of its rule read as before. Every command
// folds the history once.
func TestReportsGoByTheStoredHistory(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		found := seedGrown(t, db)
		var first *report.Report
		for _, skew := range []time.Duration{0, -24 * time.Hour, 24 * time.Hour} {
			folds := rbac.Folds.Load()
			out, err := runStored(t, "report", db, skew)
			if err != nil {
				t.Fatal(err)
			}
			if n := rbac.Folds.Load() - folds; n != 1 {
				t.Errorf("report folded %d times, want 1", n)
			}
			var r report.Report
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			r.GeneratedAt = time.Time{}
			if first == nil {
				first = &r
			}
			if !reflect.DeepEqual(r, *first) {
				t.Errorf("the machine's clock, %v off, changed the report", skew)
			}

			folds = rbac.Folds.Load()
			if out, err = runStored(t, "generate", db, skew); err != nil {
				t.Fatal(err)
			}
			if n := rbac.Folds.Load() - folds; n != 1 {
				t.Errorf("generate folded %d times, want 1", n)
			}
			var ps report.Plans
			if err := json.Unmarshal([]byte(out), &ps); err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(ps.Plans, func(p report.PlanSteps) bool { return p.Subject.Name == "excess" })
			if i < 0 {
				t.Fatal("no plan for demo/excess")
			}
			if yaml, _ := json.Marshal(ps.Plans[i]); !strings.Contains(string(yaml), "patch pods was first read in Role demo/excess at") ||
				slices.ContainsFunc(ps.Plans[i].Dropped, func(d rbac.Change) bool { return d.Permission.Verb == "patch" }) {
				t.Errorf("the plan does not keep the new permission with its reason: %s", yaml)
			}
		}

		grown, listed := ofPod(*first, "patch"), ofPod(*first, "create")
		if grown.Verdict != rbac.Unobservable || grown.HeldSince.By != rbac.ByRead || grown.HeldSince.At.Sub(found).Abs() > time.Second ||
			!strings.HasPrefix(grown.Reason, "patch pods was first read in Role demo/excess at "+grown.HeldSince.At.Format(time.RFC3339)+", so it was held for only ") {
			t.Errorf("patch pods: %+v, want Unobservable since %v", grown, found)
		}
		if listed.Verdict != rbac.Unused || listed.Reason != "" || listed.HeldSince != (rbac.Date{}) {
			t.Errorf("create pods: %+v, want Unused with no date", listed)
		}

		// All the window is before the first read, but for its last 10 minutes.
		unused := 0
		for _, s := range first.Subjects {
			for _, b := range s.Bindings {
				for _, f := range b.Rules {
					for _, p := range f.Permissions {
						if p.Verdict == rbac.Unused {
							unused++
						}
					}
				}
			}
		}
		if d := first.Dating; d == nil || d.From.By != rbac.ByRead || d.Unbroken != d.From || unused == 0 || d.Weak < unused {
			t.Errorf("dating %+v, want the first read and at least the %d Unused listed", d, unused)
		}
		if last := first.Confidence[len(first.Confidence)-1]; !strings.Contains(last, "rest on the managedFields time") {
			t.Errorf("last line of confidence %q", last)
		}
	})
}

// What a ServiceAccount holds is as new as its creation in the log, whatever
// the RBAC is read from, and a plan keeps it.
func TestReportsGoByTheBirthOfAServiceAccount(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		end := time.Now()
		seedStored(t, db, end, end)
		w, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		born := end.Add(-2 * time.Hour).UTC()
		if err := w.RecordBirths(t.Context(), "fixture", "uid-a", []rbac.Birth{{Namespace: "demo", Name: "excess", At: born}}); err != nil {
			t.Fatal(err)
		}
		why := "ServiceAccount demo/excess was created at " + born.Format(time.RFC3339) + ", so it existed for only 2h of the "
		for from, args := range map[string][]string{"stored RBAC": {"--rbac", "stored"}, "a file": {"--snapshot-file", fixtureSnapshot}} {
			out, err := runJSON("report", db, args...)
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			unused, used := ofPod(r, "create"), ofPod(r, "get")
			if unused.Verdict != rbac.Unobservable || !strings.HasPrefix(unused.Reason, why) || unused.HeldSince != (rbac.Date{At: born, By: rbac.ByLog}) {
				t.Errorf("%s: create pods: %+v, want Unobservable since %v", from, unused, born)
			}
			if used.Verdict != rbac.Used {
				t.Errorf("%s: get pods: %+v, want Used", from, used)
			}
			if out, err = runJSON("generate", db, args...); err != nil {
				t.Fatal(err)
			}
			var ps report.Plans
			if err := json.Unmarshal([]byte(out), &ps); err != nil {
				t.Fatal(err)
			}
			for _, p := range ps.Plans {
				if p.Subject.Name == "excess" && len(p.Dropped) > 0 {
					t.Errorf("%s: the plan drops %+v", from, p.Dropped)
				}
			}
		}
	})
}

// A window that begins after the collector's first read has nothing that rests
// on the objects' own times.
func TestReportOfAKnownWindowNamesNoDating(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	seedStored(t, db, time.Now(), time.Now().Add(-10*time.Minute))
	raw, err := sql.Open("sqlite", "file:"+db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE history SET from_at = ?1, unbroken_at = ?1`, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixNano()); err != nil {
		t.Fatal(err)
	}
	out, err := runStored(t, "report", db, 0, "--max-rbac-age", "1h")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"dating"`) || strings.Contains(out, "managedFields time") || !strings.Contains(out, "A permission or a subject that a collector first read") {
		t.Error("the report names a part of the window with no dates by a read")
	}
}

// The answers of mcp go by the same dates, also those about what was used
// before --idle, and all the tools' calls of one read by one fold.
func TestMCPGoesByTheStoredHistory(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	seedGrown(t, db)
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	folds := rbac.Folds.Load()
	a := askMCP(t, "--db", db, "--cluster", "fixture", "--rbac", "stored", "--idle", "72h")
	for _, verdict := range []string{"Unobservable", "Unused"} {
		got := string(ask[mcpPage](a, "explain_subject", args{"subject": "ServiceAccount:demo/excess", "verdict": verdict}).Grants)
		if grown := strings.Contains(got, `"verb":"patch","apiGroup":"","resource":"pods","verdict":"Unobservable"`); grown != strings.Contains(got, `"heldSince":{"at":`) || grown != (verdict == "Unobservable") {
			t.Errorf("%s: %s", verdict, got)
		}
	}
	a.explained("", "ServiceAccount:demo/excess")
	if n := rbac.Folds.Load() - folds; n != 1 {
		t.Errorf("%d folds, want 1", n)
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/ui"
)

const day = 24 * time.Hour

// idleArgs are the flags that read the fixture over a window of span, as of
// its end. In it demo/excess last got pods 10 days before the end, when
// something also wrote Role shared/reader, whose rule carol never used.
func idleArgs(t *testing.T, span time.Duration) []string {
	t.Helper()
	snap, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	return idleArgsOf(t, filepath.Join(t.TempDir(), "kbg.db"), snap, fixtureEnd, span)
}

// idleArgsOf are idleArgs for the RBAC snap, with the fixture moved to end
// and its usage in db.
func idleArgsOf(t *testing.T, db string, snap rbac.Snapshot, end time.Time, span time.Duration) []string {
	t.Helper()
	relabelled, moved := end.Add(-10*day), end.Sub(fixtureEnd)
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window
		Usage  []rbac.Usage
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	in.Window.Start, in.Window.End, in.Window.ClusterUID = end.Add(-span), end, "uid-a"
	in.Window = rbactest.Heard(in.Window)
	for i, u := range in.Usage {
		in.Usage[i].FirstSeen, in.Usage[i].LastSeen = u.FirstSeen.Add(moved), u.LastSeen.Add(moved)
		if u.Subject.Name == "excess" && u.Verb == "get" && u.CombinedResource() == "pods" {
			in.Usage[i].FirstSeen, in.Usage[i].LastSeen = relabelled, relabelled
		}
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Flush(context.Background(), in.Usage, in.Window, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
	for i := range snap.Roles {
		if r := &snap.Roles[i]; r.Namespace == "shared" && r.Name == "reader" {
			r.ManagedFields = append(rbactest.Old("rules"), rbactest.Entry(relabelled, "metadata"))
		}
	}
	now = func() time.Time { return end }
	loadSnapshot = func(context.Context, kubernetes.Interface) (rbac.Snapshot, error) { return snap, nil }
	t.Cleanup(func() { now, loadSnapshot = time.Now, kube.LoadSnapshot })
	return []string{"--db", db, "--cluster", "fixture", "--kubeconfig", writeFile(t, "kubeconfig", fakeKubeconfig)}
}

// runIdle runs report or generate on args and extra.
func runIdle(t *testing.T, cmd string, args []string, extra ...string) string {
	t.Helper()
	run := runReport
	if cmd == "generate" {
		run = runGenerate
	}
	var out bytes.Buffer
	if err := run(context.Background(), append(args[:len(args):len(args)], extra...), &out); err != nil {
		t.Fatalf("%s %q: %v", cmd, extra, err)
	}
	return out.String()
}

func idleReport(t *testing.T, args []string, extra ...string) report.Report {
	t.Helper()
	return decode[report.Report](t, runIdle(t, "report", args, append(extra, "--format", "json")...))
}

// verdictOf is the verdict of a permission of the core group in r.
func verdictOf(t *testing.T, r report.Report, name, verb, resource string) rbac.Verdict {
	t.Helper()
	for _, s := range r.Subjects {
		for _, b := range s.Bindings {
			for _, rule := range b.Rules {
				for _, p := range rule.Permissions {
					if s.Subject.Name == name && p.Verb == verb && p.APIGroup == "" && p.Resource == resource {
						return p.Verdict
					}
				}
			}
		}
	}
	t.Fatalf("no %s %s of %s in the report", verb, resource, name)
	return 0
}

// youngLines are the confidence lines on permissions too young to judge.
func youngLines(r report.Report) []string {
	var out []string
	for _, c := range r.Confidence {
		if strings.Contains(c, "was created or changed inside") {
			out = append(out, c)
		}
	}
	return out
}

// At one threshold report gives the page's view, the path of the log aside, and
// generate the page's plan, to the byte.
func TestIdleReadsAsThePage(t *testing.T) {
	unused := map[int]bool{}
	for _, r := range readsAsThePage(t, idleArgs(t, 30*day)) {
		unused[r.Summary.Unused] = true
	}
	if len(unused) < 3 {
		t.Errorf("unused grants %v: the thresholds do not tell apart", unused)
	}
}

// With a history both doubt a permission by its own date. The report counts one
// that is new in an old role, and none of a role that only got a label. Once
// the threshold starts after that date, both judge it.
func TestIdleReadsAsThePageByTheHistory(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		was, err := kube.ReadSnapshotFile(fixtureSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		grown := grownSnapshot(t)
		// the store dates a read by its clock, or by a later end of the window
		w, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		for _, s := range []rbac.Snapshot{was, grown} {
			o := w.Observe(t.Context(), store.RBACRead{Snapshot: store.Snapshot{Cluster: "fixture", RBAC: s}, ClusterUID: "uid-a", Began: time.Now(), Gap: time.Hour})
			if o.History != nil {
				t.Fatal(o.History)
			}
			time.Sleep(2 * time.Millisecond) // a step of SQLite's clock
		}
		reports := readsAsThePage(t, idleArgsOf(t, db, grown, time.Now().UTC().Add(10*day), 30*day))
		for preset, want := range map[string]rbac.Verdict{"": rbac.Unobservable, "30d": rbac.Unobservable, "7d": rbac.Unused, "3d": rbac.Unused} {
			r := reports[preset]
			if p := ofPod(r, "patch"); p.Verdict != want || (p.HeldSince.By == rbac.ByRead) != (want == rbac.Unobservable) {
				t.Errorf("idle %q: patch pods %+v, want %s", preset, p, want)
			}
			if got := verdictOf(t, r, "carol", "list", "configmaps"); got != rbac.Unused {
				t.Errorf("idle %q: list configmaps of carol, whose role got a label, reads %s", preset, got)
			}
			line := ""
			if preset == "" {
				line = "1 permission reads Unobservable because its role, binding or ServiceAccount was created or changed inside the 30d window. " +
					"A report without --idle reads the whole window, where that never ends: pass --idle 168h to judge the last 7 days alone."
			}
			if got := strings.Join(youngLines(r), "\n"); got != line {
				t.Errorf("idle %q: confidence\n%q\nwant\n%q", preset, got, line)
			}
		}
	})
}

// readsAsThePage compares report and generate with the page at each of its
// thresholds, and returns the page's reports.
func readsAsThePage(t *testing.T, args []string) map[string]report.Report {
	t.Helper()
	l := &ui.Loader{DB: args[1], Cluster: "fixture", Now: now, Logf: t.Logf,
		Snapshot: func(ctx context.Context) (rbac.Snapshot, error) { return loadSnapshot(ctx, nil) }}
	page := (&ui.Server{Config: ui.Config{Auth: auth.None{}, Refresh: time.Hour, MaxRBACAge: 15 * time.Minute, MaxAuditLag: 15 * time.Minute,
		Now: now, Logf: t.Logf}, Cluster: "fixture", Fetch: l.Fetch}).Handler()
	get := func(target string) string {
		rec := httptest.NewRecorder()
		page.ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost"+target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	t.Chdir(t.TempDir())
	reports := map[string]report.Report{}
	for preset, idle := range map[string]string{"": "0", "3d": "72h", "7d": "168h", "30d": "720h"} {
		got := idleReport(t, args, "--include-system", "--idle", idle)
		want := decode[ui.View](t, get("/api/v1/view?idle="+preset)).Report
		reports[preset] = want
		// the page is not told the path of the log
		got.Window.Sources = ui.WithoutPaths(got.Window.Sources)
		// the page also marks users and groups it hides until asked
		for _, r := range []report.Report{got, want} {
			for i := range r.Subjects {
				r.Subjects[i].System = false
			}
		}
		same(t, "report --idle "+idle, got, want)

		for subject, file := range map[string]string{"ServiceAccount:demo/excess": "kbg-sa-demo.excess.yaml", "User:carol": "kbg-user-carol.yaml"} {
			runIdle(t, "generate", args, "--idle", idle, "--subject", subject, "--out", file)
			got, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if want := get("/api/v1/plan?" + url.Values{"subject": {subject}, "idle": {preset}}.Encode()); string(got) != want {
				t.Errorf("generate --idle %s --subject %s:\n%s\nthe page's:\n%s", idle, subject, got, want)
			}
		}
	}
	return reports
}

// A role written 10 days ago is judged again under a threshold of 7 days, and
// a permission last used then is unused under it. Without a threshold neither
// happens, and one line names the flag. A window shorter than the threshold
// shows nothing Unused.
func TestIdleJudgesTheLastDaysAlone(t *testing.T) {
	// get and list for carol, and list for bob, who only gets
	const line = "3 permissions read Unobservable because their role, binding or ServiceAccount was created or changed inside the 30d window. " +
		"A report without --idle reads the whole window, where that never ends: pass --idle 168h to judge the last 7 days alone."
	for _, c := range []struct {
		name       string
		span       time.Duration
		idle       string
		carol, get rbac.Verdict // get and list configmaps; get pods
		line       string
	}{
		{"no flag", 30 * day, "", rbac.Unobservable, rbac.Used, line},
		{"zero", 30 * day, "0", rbac.Unobservable, rbac.Used, line},
		{"a week", 30 * day, "168h", rbac.Unused, rbac.Unused, ""},
		{"past the change", 30 * day, "264h", rbac.Unobservable, rbac.Used, ""},
		{"longer than the window", 30 * day, "744h", rbac.Unobservable, rbac.Used, ""},
		{"no flag, and the change before the window", 7 * day, "", rbac.Unused, rbac.Used, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			args := idleArgs(t, c.span)
			var flags []string
			if c.idle != "" {
				flags = []string{"--idle", c.idle}
			}
			r := idleReport(t, args, flags...)
			for _, verb := range []string{"get", "list"} {
				if got := verdictOf(t, r, "carol", verb, "configmaps"); got != c.carol {
					t.Errorf("%s configmaps of carol reads %s, want %s", verb, got, c.carol)
				}
			}
			if got := verdictOf(t, r, "excess", "get", "pods"); got != c.get {
				t.Errorf("get pods of demo/excess reads %s, want %s", got, c.get)
			}
			if got := strings.Join(youngLines(r), "\n"); got != c.line {
				t.Errorf("confidence\n%q\nwant\n%q", got, c.line)
			}
			if c.name == "longer than the window" && (r.Summary.Unused > 0 || len(r.RemovableBindings) > 0) {
				t.Errorf("%d unused, removable %v: want none", r.Summary.Unused, r.RemovableBindings)
			}
		})
	}
}

// Every output says which threshold it was judged by, and nothing without one.
func TestOutputNamesTheIdleThreshold(t *testing.T) {
	args := idleArgs(t, 30*day)
	for _, c := range []struct {
		cmd   string
		flags []string
		want  string
	}{
		{"report", []string{"--format", "json"}, `"idleSeconds": 604800,`},
		{"report", nil, "\nIdle threshold: 7d.\n"},
		{"generate", []string{"--all", "--format", "json"}, `"idleSeconds": 604800,`},
		{"generate", []string{"--all"}, "from requests between 2026-12-01T00:00:00Z and 2026-12-08T00:00:00Z, at an idle threshold of 7d.\n"},
	} {
		if out := runIdle(t, c.cmd, args, append(c.flags, "--idle", "168h")...); !strings.Contains(out, c.want) {
			t.Errorf("%s %q --idle 168h lacks %q:\n%.600s", c.cmd, c.flags, c.want, out)
		}
		bare, zero := runIdle(t, c.cmd, args, c.flags...), runIdle(t, c.cmd, args, append(c.flags, "--idle", "0")...)
		if bare != zero || strings.Contains(bare, "idleSeconds") || strings.Contains(strings.ToLower(bare), "idle threshold") {
			t.Errorf("%s %q: names a threshold with no flag, or differs with --idle 0", c.cmd, c.flags)
		}
	}
	if out, want := runIdle(t, "report", args, "--idle", "744h"), "\nIdle threshold: 31d. The log covers less than that, 30d, so nothing reads Unused.\n"; !strings.Contains(out, want) {
		t.Errorf("--idle 744h lacks %q:\n%.600s", want, out)
	}
	for cmd, run := range map[string]func(context.Context, []string) error{
		"report": func(ctx context.Context, a []string) error { return runReport(ctx, a, &bytes.Buffer{}) },
		"generate": func(ctx context.Context, a []string) error {
			return runGenerate(ctx, append(a, "--all"), &bytes.Buffer{})
		},
	} {
		if err := run(context.Background(), append(args[:len(args):len(args)], "--idle", "-1h")); err == nil || err.Error() != cmd+": --idle must not be negative" {
			t.Errorf("%s --idle -1h: %v", cmd, err)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// report applies the exceptions in force at its clock, says so in the
// Markdown, and --ignore-exceptions reports as if there were none.
func TestReportHonoursExceptions(t *testing.T) {
	ctx := context.Background()
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window  `json:"window"`
		Usage  []rbac.Usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx, in.Usage, in.Window, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	w, err := store.OpenExceptionWriter(db)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	if err := w.Put(ctx, rbac.Exception{ID: "x", Cluster: "fixture", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "excess"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "excess"},
		Scope:   getSecrets,
	}, Until: created.Add(7 * 24 * time.Hour), Reason: "monthly backup", CreatedBy: "alice", CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer func() { now = time.Now }()

	run := func(at time.Time, format string, extra ...string) string {
		t.Helper()
		now = func() time.Time { return at }
		var out bytes.Buffer
		args := append([]string{"--db", db, "--cluster", "fixture", "--snapshot-file", "../../internal/report/testdata/snapshot.yaml", "--format", format}, extra...)
		if err := runReport(ctx, args, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	secrets := func(js string) (rbac.Verdict, int) {
		t.Helper()
		var r report.Report
		if err := json.Unmarshal([]byte(js), &r); err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Subjects {
			if s.Subject.Name == "excess" {
				return s.Bindings[0].Rules[1].Verdict, r.Summary.Excepted
			}
		}
		t.Fatal("no demo/excess in the report")
		return 0, 0
	}

	day := created.Add(24 * time.Hour)
	md := run(day, "markdown")
	for _, want := range []string{
		"| 1 | `get on secrets` | Excepted | 0 |  |  |",
		"- Rule 1, get secrets: Excepted until 2026-12-21 by alice (monthly backup).",
		"## Exceptions",
		"| ServiceAccount:demo/excess | RoleBinding demo/excess → Role demo/excess | get secrets | Excepted until 2026-12-21 by alice (monthly backup) | alice | 2026-12-14 |",
		"19 grants: 10 used, 3 unused, 4 unobservable, 1 redundant, 1 excepted.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if v, n := secrets(run(day, "json")); v != rbac.Excepted || n != 1 {
		t.Errorf("json: secrets %v, %d excepted", v, n)
	}

	ignored := run(day, "markdown", "--ignore-exceptions")
	if strings.Contains(ignored, "Excepted") || !strings.Contains(ignored, "| 1 | `get on secrets` | Unused | 0 |  | Remove Role demo/excess rule 1 |") {
		t.Errorf("--ignore-exceptions still applies the exception")
	}
	if v, n := secrets(run(day, "json", "--ignore-exceptions")); v != rbac.Unused || n != 0 {
		t.Errorf("json --ignore-exceptions: secrets %v, %d excepted", v, n)
	}

	// A week later the exception has lapsed.
	if v, _ := secrets(run(created.Add(7*24*time.Hour), "json")); v != rbac.Unused {
		t.Errorf("after the week: secrets %v", v)
	}
}

// report only reads, so it works on a database file it may not write, such
// as a read-only copy, and leaves its mode alone.
func TestReportReadsReadOnlyDatabase(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	err = st.Flush(ctx, nil, rbac.Window{Cluster: "fixture", EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "file"})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o444); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err = runReport(ctx, []string{"--db", db, "--cluster", "fixture", "--snapshot-file", "../../internal/report/testdata/snapshot.yaml"}, &out)
	if err != nil {
		t.Fatalf("report on a read-only database: %v", err)
	}
	fi, err := os.Stat(db)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o444 {
		t.Fatalf("report changed the database's mode to %v", fi.Mode().Perm())
	}
}

// An exception for all findings of a subject keeps every never-used
// permission of it, in every binding, and the Markdown lists it as such.
func TestReportHonoursSubjectExceptions(t *testing.T) {
	ctx := context.Background()
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window  `json:"window"`
		Usage  []rbac.Usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx, in.Usage, in.Window, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	w, err := store.OpenExceptionWriter(db)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	if err := w.Put(ctx, rbac.Exception{ID: "all", Cluster: "fixture", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Scope:   rbac.SubjectScope(),
	}, CreatedBy: "bob", CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer func() { now = time.Now }()
	now = func() time.Time { return created.Add(time.Hour) }

	var out bytes.Buffer
	if err := runReport(ctx, []string{"--db", db, "--cluster", "fixture", "--snapshot-file", "../../internal/report/testdata/snapshot.yaml", "--format", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Subjects {
		if s.Subject.Name != "excess" {
			continue
		}
		for _, b := range s.Bindings {
			for _, rr := range b.Rules {
				for _, p := range rr.Permissions {
					if p.Verdict == rbac.Unused {
						t.Errorf("%s rule %d: %s %s still unused", b.Binding, rr.RuleIndex, p.Verb, p.Resource)
					}
				}
			}
		}
	}
	for _, rm := range r.RemovableBindings {
		for _, s := range rm.Subjects {
			if s.Name == "excess" {
				t.Errorf("demo/excess still to be taken out of %s", rm.Binding)
			}
		}
	}
	if r.Summary.Excepted == 0 {
		t.Error("nothing excepted")
	}
	out.Reset()
	if err := runReport(ctx, []string{"--db", db, "--cluster", "fixture", "--snapshot-file", "../../internal/report/testdata/snapshot.yaml"}, &out); err != nil {
		t.Fatal(err)
	}
	if want := "| ServiceAccount:demo/excess | every binding | all findings of the subject | Excepted indefinitely by bob | bob | 2026-12-14 |"; !strings.Contains(out.String(), want) {
		t.Errorf("markdown lacks %q", want)
	}
}

// fakeKubeconfig names an API that is never called: loadSnapshot is replaced.
const fakeKubeconfig = `apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
users: [{name: u, user: {token: x}}]
`

// The fixture's window ends at Dec 8 00:00 UTC.
var fixtureEnd = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)

// lagSnapshot is the fixture's RBAC with the review's case: the rule list
// configmaps that Role demo/excess gained after the window's end.
func lagSnapshot(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	exec := "  - {apiGroups: [\"\"], resources: [pods/exec], verbs: [get, create]}\n"
	if !strings.Contains(string(raw), exec) {
		t.Fatal("the fixture's demo/excess changed")
	}
	return writeFile(t, "snapshot.yaml", strings.Replace(string(raw), exec, exec+"  - {apiGroups: [\"\"], resources: [configmaps], verbs: [list]}\n", 1))
}

// lagRun runs report or generate on the fixture at the clock at, reading
// RBAC from snapshot as from the API unless args name --snapshot-file.
func lagRun(t *testing.T, snapshot, cmd string, at time.Time, args ...string) (string, error) {
	t.Helper()
	now = func() time.Time { return at }
	loadSnapshot = func(context.Context, kubernetes.Interface) (rbac.Snapshot, error) {
		return kube.ReadSnapshotFile(snapshot)
	}
	t.Cleanup(func() { now, loadSnapshot = time.Now, kube.LoadSnapshot })
	args = append([]string{"--db", fixtureDB(t), "--cluster", "fixture", "--kubeconfig", writeFile(t, "kubeconfig", fakeKubeconfig)}, args...)
	run := runReport
	if cmd == "generate" {
		run = runGenerate
	}
	var out bytes.Buffer
	err := run(context.Background(), args, &out)
	return out.String(), err
}

func lagReport(t *testing.T, snapshot string, at time.Time, args ...string) report.Report {
	t.Helper()
	out, err := lagRun(t, snapshot, "report", at, append([]string{"--format", "json"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// verdicts are the verdicts of every permission of r, and the reason of
// list configmaps of demo/excess.
func verdicts(r report.Report) (map[rbac.Verdict]int, string) {
	count, configmaps := map[rbac.Verdict]int{}, ""
	for _, s := range r.Subjects {
		for _, b := range s.Bindings {
			for _, rule := range b.Rules {
				for _, p := range rule.Permissions {
					count[p.Verdict]++
					if s.Subject.Name == "excess" && p.Resource == "configmaps" {
						configmaps = p.Verdict.String() + " " + p.Reason
					}
				}
			}
		}
	}
	return count, configmaps
}

const lagWhy = "The audit log ends at Dec 8 00:00 UTC, 24h before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag 25h to accept that"

// A log that ends a day before RBAC was read proposes nothing: the report
// says why first, no permission reads Unused, the rule demo/excess gained
// since is no High removal, and generate drops nothing.
func TestLaggingLogHoldsReportAndGenerate(t *testing.T) {
	snapshot := lagSnapshot(t)
	at := fixtureEnd.Add(24 * time.Hour)
	r := lagReport(t, snapshot, at)
	if len(r.Warnings) == 0 || r.Warnings[0] != lagWhy {
		t.Errorf("warnings %q, want first %q", r.Warnings, lagWhy)
	}
	count, configmaps := verdicts(r)
	if count[rbac.Unused] > 0 || count[rbac.Redundant] > 0 || r.Summary.Unused+r.Summary.Redundant > 0 {
		t.Errorf("verdicts %v, summary %+v: want none Unused or Redundant", count, r.Summary)
	}
	if configmaps != "Unobservable "+lagWhy {
		t.Errorf("list configmaps of demo/excess: %q", configmaps)
	}
	if len(r.RemovableBindings)+len(r.Risks.Remove)+len(r.Risks.Narrow) > 0 {
		t.Errorf("removable %v, remove %v, narrow %v: want nothing", r.RemovableBindings, r.Risks.Remove, r.Risks.Narrow)
	}
	md, err := lagRun(t, snapshot, "report", at)
	if err != nil || !strings.Contains(md, lagWhy) {
		t.Errorf("markdown lacks the reason: %v\n%s", err, md)
	}

	out, err := lagRun(t, snapshot, "generate", at, "--subject", "ServiceAccount:demo/excess")
	if want := "generate: ServiceAccount:demo/excess: no plan: " + lagWhy; err == nil || err.Error() != want || out != "" {
		t.Errorf("generate --subject: %v, output %q; want %q", err, out, want)
	}
	out, err = lagRun(t, snapshot, "generate", at, "--all", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var ps report.Plans
	if err := json.Unmarshal([]byte(out), &ps); err != nil {
		t.Fatal(err)
	}
	if len(ps.Plans) == 0 {
		t.Error("generate --all: no plan says why")
	}
	for _, p := range ps.Plans {
		if p.Skipped != lagWhy || len(p.Dropped)+len(p.Narrowed) > 0 {
			t.Errorf("generate --all: %s skipped %q, dropped %v, narrowed %v", p.Subject, p.Skipped, p.Dropped, p.Narrowed)
		}
	}

	// the limit raised past the lag: the rule gained since reads Unused and is dropped, as on the merge base
	if _, configmaps := verdicts(lagReport(t, snapshot, at, "--max-audit-lag", "25h")); configmaps != "Unused " {
		t.Errorf("--max-audit-lag 25h: list configmaps of demo/excess %q", configmaps)
	}
	out, err = lagRun(t, snapshot, "generate", at, "--subject", "ServiceAccount:demo/excess", "--max-audit-lag", "25h")
	if err != nil || !strings.Contains(out, "configmaps") {
		t.Errorf("--max-audit-lag 25h: generate drops no configmaps: %v\n%s", err, out)
	}
}

// suggested is the value that msg tells the operator to pass flag.
func suggested(t *testing.T, msg, flag string) string {
	t.Helper()
	_, rest, ok := strings.Cut(msg, "pass "+flag+" ")
	if !ok {
		t.Fatalf("%q suggests no %s", msg, flag)
	}
	value, _, _ := strings.Cut(rest, " ")
	return value
}

// The --max-audit-lag that a held report suggests is one report and generate
// parse, and it lifts the hold, also where it comes to whole days.
func TestSuggestedMaxAuditLagIsAccepted(t *testing.T) {
	snapshot := lagSnapshot(t)
	for _, lag := range []time.Duration{16 * time.Minute, 24 * time.Hour, 47*time.Hour + 10*time.Minute, 72 * time.Hour, 30*24*time.Hour - time.Second} {
		at := fixtureEnd.Add(lag)
		r := lagReport(t, snapshot, at)
		if len(r.Warnings) == 0 {
			t.Errorf("a lag of %s: the report is not held", lag)
			continue
		}
		value := suggested(t, r.Warnings[0], "--max-audit-lag")
		for _, cmd := range []string{"report", "generate"} {
			args := []string{"--format", "json", "--max-audit-lag", value}
			if cmd == "generate" {
				args = append(args, "--all")
			}
			if out, err := lagRun(t, snapshot, cmd, at, args...); err != nil || strings.Contains(out, "The audit log ends at") {
				t.Errorf("a lag of %s: %s --max-audit-lag %s: error %v; want no error and no hold", lag, cmd, value, err)
			}
		}
	}
}

// changesLine and workloadsLine are the confidence lines added since the sums
// below were taken, and unrunCause what another one gained.
var (
	changesLine   = regexp.MustCompile(`,?\n[ -]*"?A grant whose role or binding last changed inside the window.*#when-a-grant-last-changed"?`)
	workloadsLine = regexp.MustCompile(`,?\n[ -]*"?The cluster's workloads were not read, .*A snapshot file has none\."?`)
)

const unrunCause = " or from a workload that did not run"

// seenField is what the fixture's window gained since then.
var seenField = regexp.MustCompile(`(?s),\n    "seen": \{.*?\n    \}`)

// policyHint is what the line on the audit policy gained since then.
var policyHint = regexp.MustCompile(` Give the policy to collect with [^"\n]*`)

// lagSum is the sum of the JSON and the Markdown report at the clock at,
// without what was added since.
func lagSum(t *testing.T, snapshot string, at time.Time, args ...string) string {
	t.Helper()
	var all []byte
	for _, format := range []string{"json", "markdown"} {
		out, err := lagRun(t, snapshot, "report", at, append([]string{"--format", format}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		if !changesLine.MatchString(out) {
			t.Errorf("the %s report does not say which changes are missed", format)
		}
		if !workloadsLine.MatchString(out) || !strings.Contains(out, unrunCause) {
			t.Errorf("the %s report does not say that it knows no workloads", format)
		}
		for _, added := range []*regexp.Regexp{changesLine, workloadsLine, seenField, policyHint} {
			out = added.ReplaceAllString(out, "")
		}
		all = append(all, strings.Replace(out, unrunCause, "", 1)...)
	}
	return fmt.Sprintf("%x", sha256.Sum256(all))[:24]
}

// Within the limit, with the limit raised past the lag, and with a window
// that ends after the read, the report has the merge base's bytes.
func TestLogWithinTheLimitHasTheMergeBaseReport(t *testing.T) {
	snapshot := lagSnapshot(t)
	// sums of the merge base's report of the same inputs and clock, taken again
	// since what erin may grant with its RoleBinding reads Unobservable, and the
	// rule of ci/deployer keeps update on */finalizers
	const fiveMinutes, aDay, before = "bc8b12288c9ea27d79ee279f", "2491e7cf6115aa9b697dd156", "bcaa8446c1a5d2c1fe8960e4"
	if got := lagSum(t, snapshot, fixtureEnd.Add(5*time.Minute)); got != fiveMinutes {
		t.Errorf("5m after the end: %s, want the merge base's %s", got, fiveMinutes)
	}
	if got := lagSum(t, snapshot, fixtureEnd.Add(24*time.Hour), "--max-audit-lag", "25h"); got != aDay {
		t.Errorf("24h after the end, --max-audit-lag 25h: %s, want the merge base's %s", got, aDay)
	}
	if got := lagSum(t, snapshot, fixtureEnd.Add(-time.Hour)); got != before {
		t.Errorf("an hour before the end: %s, want the merge base's %s", got, before)
	}
}

// RBAC from a file has no time it was read at: no hold, and one confidence
// line, after the window's, that names the log's end.
func TestSnapshotFileSaysItsLagIsUnknown(t *testing.T) {
	snapshot := lagSnapshot(t)
	r := lagReport(t, snapshot, fixtureEnd.Add(24*time.Hour), "--snapshot-file", snapshot)
	if count, _ := verdicts(r); len(r.Warnings) > 0 || count[rbac.Unused] == 0 {
		t.Errorf("warnings %q, verdicts %v: want no hold", r.Warnings, count)
	}
	want := "RBAC was read from a file, so a permission first used after the log's end (Dec 8 00:00 UTC) reads Unused."
	var lines []string
	for _, c := range r.Confidence {
		if strings.Contains(c, "from a file") {
			lines = append(lines, c)
		}
	}
	if len(lines) != 1 || lines[0] != want || len(r.Confidence) < 2 || r.Confidence[1] != want {
		t.Errorf("confidence %q, want %q second", r.Confidence, want)
	}
	if _, err := lagRun(t, snapshot, "report", fixtureEnd, "--max-audit-lag", "0s"); err == nil || !strings.Contains(err.Error(), "--max-audit-lag must be positive") {
		t.Errorf("--max-audit-lag 0s: %v", err)
	}
}

// --out writes the report to its file and nothing to stdout; a file that
// cannot be made, an unknown format and a database without the cluster's
// events are refused, the last naming the clusters it has, if any.
func TestReportOutputAndRefusals(t *testing.T) {
	db, _ := collectLines(t, events(4, "allow"))
	snapshot := writeFile(t, "rbac.yaml", inputsSnapshot)
	path := filepath.Join(t.TempDir(), "report.json")
	stdout, err := reportOn(db, snapshot, "--format", "json", "--out", path)
	if err != nil || stdout != "" {
		t.Fatalf("--out: %v, stdout %q", err, stdout)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(raw, &r); err != nil || r.Window.Cluster != "demo" || r.Window.EventsCounted != 4 {
		t.Errorf("the file holds %.200s (%v)", raw, err)
	}

	empty := filepath.Join(t.TempDir(), "empty.db")
	st, err := store.Open(empty)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for _, c := range []struct {
		db   string
		args []string
		want string
	}{
		{db, []string{"--out", filepath.Join(t.TempDir(), "missing", "r.md")}, "no such file or directory"},
		{db, []string{"--format", "yaml"}, "report: --format must be json or markdown"},
		{db, []string{"--cluster", "prod"}, `report: no events recorded for cluster "prod" in ` + db + `; it has clusters demo (pass --cluster)`},
		{empty, nil, `report: no events recorded for cluster "demo" in ` + empty},
	} {
		out, err := reportOn(c.db, snapshot, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) || out != "" {
			t.Errorf("%q: %v, want %q; stdout %q", c.args, err, c.want, out)
		}
		if c.db == empty && strings.Contains(err.Error(), "it has clusters") {
			t.Errorf("an empty database names clusters: %v", err)
		}
	}
}

// kubectl leaves managedFields out of what it prints unless asked. Such a
// file dates nothing, so no permission reads Unused, the report says first how
// to write a better one, and a plan takes nothing away.
func TestSnapshotFileWithoutManagedFieldsProposesNothing(t *testing.T) {
	raw, err := os.ReadFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`(,|\n   ) managedFields: ([&*]\w+)( \[.*\])?`).ReplaceAllString(string(raw), "")
	if strings.Contains(bare, "managedFields: ") {
		t.Fatal("the fixture's managedFields were not all removed")
	}
	snapshot := writeFile(t, "rbac.yaml", bare)
	r := lagReport(t, snapshot, fixtureEnd, "--snapshot-file", snapshot)
	want := "Write the file with kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields."
	if len(r.Warnings) == 0 || !strings.HasPrefix(r.Warnings[0], "No object of the RBAC snapshot has managedFields, so nothing reads Unused") || !strings.HasSuffix(r.Warnings[0], want) {
		t.Errorf("warnings %q, want one that ends %q", r.Warnings, want)
	}
	if count, _ := verdicts(r); count[rbac.Unused] != 0 || count[rbac.Used] == 0 || count[rbac.Unobservable] == 0 {
		t.Errorf("verdicts %v, want no Unused beside the Used", count)
	}
	out, err := lagRun(t, snapshot, "generate", fixtureEnd, "--snapshot-file", snapshot, "--subject", "ServiceAccount:demo/excess", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "--idle") || !strings.Contains(out, "has no managedFields, so a change of its") {
		t.Errorf("the plan does not say why it keeps the binding: %s", out)
	}
}

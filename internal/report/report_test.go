package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fixtureReport(t *testing.T) Report {
	t.Helper()
	return fixtureReportWith(t, analyze.Options{})
}

func fixtureReportWith(t *testing.T, opts analyze.Options) Report {
	t.Helper()
	snap, usage, w := fixture(t)
	return Build(analyze.Analyze(snap, usage, w, opts), time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
}

func fixture(t *testing.T) (rbac.Snapshot, []rbac.Usage, rbac.Window) {
	t.Helper()
	snap, err := kube.ReadSnapshotFile("testdata/snapshot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/usage.json")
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
	return snap, in.Usage, in.Window
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/report -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the golden file; rerun with -update and review the diff", path)
	}
}

func TestGoldenJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, fixtureReport(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.golden.json", buf.Bytes())

	// The JSON is stable: it round-trips through the report types unchanged.
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	if err := WriteJSON(&again, back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Error("JSON report does not round-trip")
	}
}

// Programs read the JSON, so writing it one subject at a time must not move a
// byte of what json.Encoder writes for the whole report.
func TestWriteJSONMatchesTheEncoder(t *testing.T) {
	full := fixtureReportWith(t, analyze.Options{IncludeSystem: true, Workloads: fixtureWorkloads()})
	if len(full.Subjects) < 3 {
		t.Fatalf("%d subjects do not test what stands between them", len(full.Subjects))
	}
	full.Warnings = []string{"\n  \"subjects\": null", "<a> & \u2028"}
	full.Dating = &Dating{Weak: 2}
	full.Exceptions = []rbac.Exception{{ID: "x", Scope: rbac.SubjectScope()}}
	one, none, empty := full, full, full
	one.Subjects = full.Subjects[:1]
	none.Subjects = nil
	empty.Subjects = []SubjectReport{}
	bare := full
	bare.Subjects = []SubjectReport{{}, {Bindings: []BindingReport{}}}
	for name, r := range map[string]Report{"full": full, "one": one, "none": none, "empty": empty, "bare": bare, "zero": {}} {
		var got, want bytes.Buffer
		if err := WriteJSON(&got, r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		enc := json.NewEncoder(&want)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Errorf("%s: WriteJSON differs from json.Encoder:\n%s\nwant:\n%s", name, got.Bytes(), want.Bytes())
		}
	}
}

type fullDisk struct{ left int }

func (d *fullDisk) Write(p []byte) (int, error) {
	if len(p) > d.left {
		return 0, errors.New("disk full")
	}
	d.left -= len(p)
	return len(p), nil
}

func TestWriteJSONSaysWhatFailed(t *testing.T) {
	r := fixtureReport(t)
	if err := WriteJSON(&fullDisk{}, r); err == nil {
		t.Error("a report that ends at its last flush on a full disk was no error")
	}
	for len(r.Subjects) < 1000 {
		r.Subjects = append(r.Subjects, r.Subjects...)
	}
	if err := WriteJSON(&fullDisk{left: 100 << 10}, r); err == nil {
		t.Error("a disk that filled between two subjects was no error")
	}
	r.Subjects = []SubjectReport{{Bindings: []BindingReport{{Rules: []RuleReport{{}}}}}}
	if err := WriteJSON(io.Discard, r); err == nil {
		t.Error("a rule without a verdict was no error")
	}
	r.GeneratedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := WriteJSON(io.Discard, r); err == nil {
		t.Error("a time JSON cannot hold was no error")
	}
}

func TestGoldenMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, fixtureReport(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.golden.md", buf.Bytes())
}

// The same cluster with its workloads: ci/deployer is a monthly CronJob's,
// kube-system/coredns a Deployment's at zero, demo/excess one's that started
// before the window, and web/app a Deployment's that the window saw start.
func fixtureWorkloads() rbac.Workloads {
	at := func(day int) time.Time { return time.Date(2026, 11, day, 3, 0, 0, 0, time.UTC) }
	return rbac.Workloads{Read: true, Unlisted: []string{"statefulsets"}, Items: []rbac.Workload{
		{Namespace: "ci", Kind: "CronJob", Name: "release", ServiceAccount: "deployer", Schedule: "0 3 1 * *", Created: at(-90), LastRun: at(1)},
		{Namespace: "demo", Kind: "Deployment", Name: "excess", ServiceAccount: "excess", Pods: []string{"excess-1"}, Started: at(20), Replicas: new(int32(1))},
		{Namespace: "kube-system", Kind: "Deployment", Name: "coredns", ServiceAccount: "coredns", Replicas: new(int32(0))},
		{Namespace: "web", Kind: "Deployment", Name: "app", ServiceAccount: "app", Pods: []string{"app-1"}, Started: at(33), Replicas: new(int32(1))},
	}}
}

func TestGoldenWorkloads(t *testing.T) {
	r := fixtureReportWith(t, analyze.Options{IncludeSystem: true, Workloads: fixtureWorkloads()})
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, r); err != nil {
		t.Fatal(err)
	}
	golden(t, "workloads.golden.md", buf.Bytes())
}

// RBAC takes "get,list" for one verb, which no request has. In text it is
// quoted, so that who follows a suggestion by hand does not write two.
func TestAValueWithACommaReadsAsOneValue(t *testing.T) {
	for want, r := range map[string]rbacv1.PolicyRule{
		`get,list on pods, jobs.batch [names: a,b]`: {Verbs: []string{"get", "list"}, APIGroups: []string{""},
			Resources: []string{"pods", "jobs.batch"}, ResourceNames: []string{"a", "b"}},
		`"get,list" on "pods, secrets" [names: "a,b"]`: {Verbs: []string{"get,list"}, APIGroups: []string{""},
			Resources: []string{"pods, secrets"}, ResourceNames: []string{"a,b"}},
		`get on "/a,/b", /metrics`: {Verbs: []string{"get"}, NonResourceURLs: []string{"/a,/b", "/metrics"}},
	} {
		if got := FormatRule(r); got != want {
			t.Errorf("rule %q reads %s, want %s", r, got, want)
		}
	}
	perm := rbac.Permission{Verb: "get,list", APIGroup: "x,y", Resource: "pods"}
	if got, want := formatPermission(perm), `"get,list" "pods.x,y"`; got != want {
		t.Errorf("permission reads %s, want %s", got, want)
	}
	url := rbac.Permission{Verb: "get", NonResourceURL: "/a,/b"}
	got := changes([]rbac.Change{{Permission: perm}, {Permission: url}})
	if want := `"get,list" "pods.x,y"; get "/a,/b"`; len(got) != 1 || !strings.HasSuffix(got[0], ": "+want) {
		t.Errorf("dropped permissions read %q, want %s", got, want)
	}
}

// A report with system subjects flags them, and every other subject reads
// exactly as in the default report.
func TestIncludeSystemFlagsSubjectsOnly(t *testing.T) {
	def, all := fixtureReport(t), fixtureReportWith(t, analyze.Options{IncludeSystem: true})
	plain := map[rbac.Subject]SubjectReport{}
	for _, s := range def.Subjects {
		plain[s.Subject] = s
	}
	system := 0
	for _, s := range all.Subjects {
		if s.System {
			system++
			if _, ok := plain[s.Subject]; ok {
				t.Errorf("%s is in the default report but flagged system", s.Subject)
			}
			continue
		}
		want, ok := plain[s.Subject]
		if !ok {
			t.Errorf("%s is not system but missing from the default report", s.Subject)
			continue
		}
		got, _ := json.Marshal(s)
		exp, _ := json.Marshal(want)
		if !bytes.Equal(got, exp) {
			t.Errorf("%s differs with IncludeSystem:\n got %s\nwant %s", s.Subject, got, exp)
		}
	}
	if system == 0 || len(all.Subjects)-system != len(def.Subjects) {
		t.Fatalf("%d subjects, %d system, default has %d", len(all.Subjects), system, len(def.Subjects))
	}
}

// The API server retries a rejected batch and then drops it; the report must
// not claim it is never retried.
func TestConfidenceWebhookRejections(t *testing.T) {
	got := strings.Join(confidence(rbac.Window{WebhookBatches: rbac.WebhookBatches{Rejected: 2}}, analyze.Dating{}, rbac.Workloads{}), "\n")
	if strings.Contains(got, "does not retry") || !strings.Contains(got, "2 distinct webhook batches were rejected") ||
		!strings.Contains(got, "retries") {
		t.Fatalf("confidence:\n%s", got)
	}
}

// A delivery refused with 429 is retried; one refused every time is dropped.
func TestConfidenceWebhookThrottled(t *testing.T) {
	got := strings.Join(confidence(rbac.Window{WebhookBatches: rbac.WebhookBatches{Throttled: 3}}, analyze.Dating{}, rbac.Workloads{}), "\n")
	if !strings.Contains(got, "3 webhook deliveries were refused with 429") {
		t.Fatalf("confidence:\n%s", got)
	}
}

// A binding says which of itself and its role Kubernetes maintains, and a
// binding that has neither carries no managed field at all.
func TestManagedBindings(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: system:discovery, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{nonResourceURLs: [/api, /version], verbs: [get]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: system:discovery, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:discovery}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: dev}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: ci-discovery}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:discovery}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: reader, namespace: ci}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: reader, namespace: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
`))
	if err != nil {
		t.Fatal(err)
	}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)})
	r := Build(analyze.Analyze(snap, nil, w, analyze.Options{}), w.End)
	got := map[string]Managed{}
	for _, s := range r.Subjects {
		for _, b := range s.Bindings {
			got[b.Binding.Name] = b.Managed
		}
	}
	want := map[string]Managed{
		"system:discovery": {Binding: true, Role: true},
		"ci-discovery":     {Role: true},
		"reader":           {},
	}
	if len(got) != len(want) {
		t.Fatalf("bindings %v, want %v", got, want)
	}
	for name, m := range want {
		if got[name] != m {
			t.Errorf("%s: managed %+v, want %+v", name, got[name], m)
		}
	}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), `"managed": {`); n != 2 {
		t.Errorf(`"managed" appears %d times in the JSON, want 2 (only the two bindings that have it)`, n)
	}
}

// The Markdown report names each danger's action without telling anyone to
// drop a wildcard that is in use, and prints the counts of rows left out even
// when there is nothing to list.
func TestMarkdownRisks(t *testing.T) {
	const roles = `
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: admin-ish}
  rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin-ish}
  subjects: [{kind: ServiceAccount, name: ci, namespace: %s}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: secrets}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: all}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secrets}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: %s}]
`
	markdown := func(namespace, group string) string {
		t.Helper()
		snap, err := rbactest.ParseSnapshot([]byte(fmt.Sprintf(roles, namespace, group)))
		if err != nil {
			t.Fatal(err)
		}
		w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)})
		var buf bytes.Buffer
		if err := WriteMarkdown(&buf, Build(analyze.Analyze(snap, nil, w, analyze.Options{}), w.End)); err != nil {
			t.Fatal(err)
		}
		out, _, _ := strings.Cut(buf.String(), "## Removable bindings")
		return out
	}
	got := markdown("ci", "system:authenticated")
	for _, want := range []string{
		"Never used from Dec 1 00:00 to Dec 8 00:00 UTC (7d).",
		"| Critical | Group:system:authenticated (everyone) | ClusterRoleBinding all → ClusterRole secrets rule 0 | `list secrets` | read-secrets | Take the subject out of ClusterRoleBinding all, or delete",
		"| Critical | ServiceAccount:ci/ci | ClusterRoleBinding ci → ClusterRole admin-ish rule 0 | `* *.*` | full-control | Replace the wildcard in ClusterRole admin-ish rule 0 with what the subject uses, leaving these dangers out. No other subject needs the wildcard there. First rule out uses the log cannot show: verb * includes bind,",
		" more in the JSON report. |",
		"read-secrets | held by every signed-in identity and every ServiceAccount. |",
		"- **full-control**: ",
		"Left out: 0 rows of the 0 control-plane subjects hidden by default, 0 rows that Kubernetes manages, 0 rows that an exception keeps.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	empty := markdown("kube-system", "system:nodes")
	if strings.Count(empty, "None.") != 3 || !strings.Contains(empty, "Left out: 2 rows of the 2 control-plane subjects hidden by default") || strings.Contains(empty, "| Critical") {
		t.Errorf("with only control-plane subjects\n%s", empty)
	}
}

// One duration format everywhere: a 24s window reads 24s, never 0s or
// empty, and a 71h window reads 71h in the confidence line and the risks.
func TestWindowDurationsAgree(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	row := rbac.RiskRow{Subject: rbac.Subject{Kind: rbac.KindUser, Name: "u"}, Level: rbac.High, IDs: []string{"read-secrets"}}
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{24 * time.Second, "24s"}, {71 * time.Hour, "71h"}, {7 * 24 * time.Hour, "7d"}} {
		for _, observedFrom := range []time.Time{{}, start.Add(-time.Hour)} {
			w := rbactest.Heard(rbac.Window{Cluster: "c", Start: start, End: start.Add(c.d), ObservedFrom: observedFrom, EventsSeen: 1})
			r := Build(analyze.Result{Window: w, Risks: rbac.Risks{Remove: []rbac.RiskRow{row}}}, start)
			var b bytes.Buffer
			if err := WriteMarkdown(&b, r); err != nil {
				t.Fatal(err)
			}
			md := b.String()
			for _, bad := range []string{"()", "0s)", "0m0s", "h0m"} {
				if strings.Contains(md, bad) {
					t.Errorf("%v window: markdown has %q", c.d, bad)
				}
			}
			inConfidence := "(" + c.want + ")"
			if !observedFrom.IsZero() {
				inConfidence = "in the last " + c.want + " before"
			}
			if !strings.Contains(r.Confidence[0], inConfidence) {
				t.Errorf("%v window: confidence %q lacks %q", c.d, r.Confidence[0], inConfidence)
			}
			if !strings.Contains(md, " UTC ("+c.want+").") {
				t.Errorf("%v window: the risks lack %q:\n%s", c.d, "("+c.want+")", md)
			}
		}
	}
}

// The summary counts hidden subjects and the risks count rows; each says
// which, and the risks line names the same subject count.
func TestHiddenCountsAgree(t *testing.T) {
	r := Build(analyze.Result{Window: rbac.Window{Cluster: "c", EventsSeen: 1}, Excluded: 1}, time.Time{})
	var b bytes.Buffer
	if err := WriteMarkdown(&b, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"1 control-plane subject hidden.",
		"Left out: 0 rows of the 1 control-plane subject hidden by default,",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, b.String())
		}
	}
}

// A webhook collector reads no log lines, and one delivery is singular.
func TestConfidenceWebhookWording(t *testing.T) {
	got := strings.Join(DataLoss(rbac.Window{Sources: []string{"webhook"}, EventsMalformed: 2,
		NamedResources: []rbac.NamedResource{{}}, WebhookBatches: rbac.WebhookBatches{Throttled: 1}}), "\n")
	for _, want := range []string{"1 webhook delivery was refused with 429", "2 webhook events were not valid audit events and were skipped."} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "log line") {
		t.Errorf("webhook data loss names log lines:\n%s", got)
	}
}

// The confidence lines say how much of the window the log covered, apart
// from the time it was not read and the time nothing was written, and list
// the stretches with no record apart from those the collector could not read.
func TestConfidenceStatesCoverage(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return start.Add(time.Duration(h) * time.Hour) }
	w := rbac.Window{Cluster: "c", Start: at(0), End: at(110), EventsSeen: 1, NamedResources: []rbac.NamedResource{{}}, Gaps: []rbac.Gap{
		{From: at(10), To: at(74), Quiet: true, Msg: "no audit record was written"},
		{From: at(80), To: at(90), Msg: "audit.log was replaced"},
	}}
	got := Build(analyze.Result{Window: w}, start).Confidence
	for _, want := range []string{"(110h)", "The log covers 36h of it", "nothing was written for 64h", "10h was not read"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("first confidence line lacks %q: %q", want, got[0])
		}
	}
	loss := DataLoss(w)
	if len(loss) != 2 {
		t.Fatalf("data loss %q, want a line for the unread stretch and one for the quiet one", loss)
	}
	if !strings.Contains(loss[0], "could not read 1 part of the log") || strings.Contains(loss[0], "no audit record") {
		t.Errorf("unread line %q", loss[0])
	}
	if !strings.Contains(loss[1], "1 stretch of the log holds no record") || !strings.Contains(loss[1], "Dec 1 10:00 to Dec 4 02:00 UTC") {
		t.Errorf("quiet line %q", loss[1])
	}

	w.Gaps = nil
	if full := Build(analyze.Result{Window: w}, start).Confidence[0]; strings.Contains(full, "covers") {
		t.Errorf("a window with no gap states its coverage: %q", full)
	}
}

// Each cause of lost data gets its own line, since what it hid may read
// Unused; a window that lost nothing, or lost it outside the window, gets
// none.
func TestDataLossNamesEachCause(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return start.Add(time.Duration(h) * time.Hour) }
	gaps := func(gs ...rbac.Gap) func(*rbac.Window) { return func(w *rbac.Window) { w.Gaps = gs } }
	var seven []rbac.Gap
	for h := range 7 {
		seven = append(seven, rbac.Gap{From: at(2 * h), To: at(2*h + 1), Msg: "audit.log was replaced"})
	}
	for _, c := range []struct {
		name string
		edit func(*rbac.Window)
		want string // empty: no line
	}{
		{"nothing lost", func(*rbac.Window) {}, ""},
		{"no object names", func(w *rbac.Window) { w.NamedResources = nil }, "Object names were not recorded, so every grant with resourceNames is Unobservable."},
		{"an unread stretch", gaps(rbac.Gap{From: at(2), To: at(3), Msg: "audit.log was replaced"}),
			"could not read 1 part of the log; activity in those gaps is missing and may show as Unused: Dec 1 02:00 to 03:00 UTC: audit.log was replaced"},
		{"unread from a time on", gaps(rbac.Gap{From: at(40), Msg: "the collector stopped"}), "may show as Unused: from Dec 2 16:00 UTC: the collector stopped"},
		{"unread at no known time", gaps(rbac.Gap{Msg: "saved positions were dropped"}), "may show as Unused: saved positions were dropped"},
		{"seven unread stretches", gaps(seven...), "could not read 7 parts of the log"},
		{"an unread stretch after the window", gaps(rbac.Gap{From: at(50), To: at(60), Msg: "later"}), ""},
		{"one kind of request missing", gaps(rbac.Gap{From: at(5), To: at(9), Class: "verb:get", Msg: "no get requests"}),
			"1 stretch of the log lacks one kind of request while others arrived; permissions of that kind read Unobservable: Dec 1 05:00 to 09:00 UTC (get): no get requests"},
		{"one truncated line", func(w *rbac.Window) { w.EventsTruncated = 1 }, "1 log line was cut short by the log service"},
		{"truncated lines", func(w *rbac.Window) { w.EventsTruncated = 3 }, "3 log lines were cut short by the log service"},
		{"late records unread", func(w *rbac.Window) { w.Settled = at(47) },
			"Records dated after Dec 2 23:00 UTC that reached the log late are not read yet; requests in them may show as Unused until they are."},
		{"late records read to the end", func(w *rbac.Window) { w.Settled = w.End }, ""},
		{"malformed lines and events", func(w *rbac.Window) { w.Sources, w.EventsMalformed = []string{"file", "webhook"}, 1 },
			"1 log line or webhook event was not a valid audit event and was skipped."},
	} {
		w := rbac.Window{Start: at(0), End: at(48), NamedResources: []rbac.NamedResource{{}}}
		c.edit(&w)
		got := DataLoss(w)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %q, want no line", c.name, got)
		case c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)):
			t.Errorf("%s: %q, want one line with %q", c.name, got, c.want)
		}
	}
	if got := DataLoss(rbac.Window{Start: at(0), End: at(48), NamedResources: []rbac.NamedResource{{}}, Gaps: seven}); !strings.HasSuffix(got[0], "UTC: audit.log was replaced; and 2 more") {
		t.Errorf("seven gaps list five and the rest as a count: %q", got[0])
	}
}

// Requests no binding accounts for suggest a snapshot of another cluster;
// the warning counts the subjects and names the first five.
func TestUnboundSubjectsAreCountedAndNamed(t *testing.T) {
	var subjects []rbac.Subject
	for i := range 7 {
		subjects = append(subjects, rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: fmt.Sprint("app-", i)})
	}
	want := "7 subjects made allowed requests but no binding in the RBAC snapshot names them or a group they were seen in: " +
		"ServiceAccount:demo/app-0, ServiceAccount:demo/app-1, ServiceAccount:demo/app-2, ServiceAccount:demo/app-3, ServiceAccount:demo/app-4, and 2 more. " +
		"Check that the snapshot is of the cluster the audit log came from."
	r := Build(analyze.Result{Window: rbac.Window{Cluster: "c", EventsSeen: 7, EventsCounted: 7}, Unbound: subjects}, time.Time{})
	if !slices.Contains(r.Warnings, want) {
		t.Errorf("warnings %q, want %q", r.Warnings, want)
	}
	if r := Build(analyze.Result{Window: rbactest.Heard(rbac.Window{Cluster: "c", EventsSeen: 7, EventsCounted: 7})}, time.Time{}); len(r.Warnings) != 0 {
		t.Errorf("every request accounted for, yet warnings %q", r.Warnings)
	}
}

// A held report says why first, and lists nothing to remove.
func TestHeldReportSaysWhyFirst(t *testing.T) {
	why := "RBAC was last read at Dec 8 11:40 UTC, and reads have failed since: the grants may have changed"
	r := fixtureReportWith(t, analyze.Options{Hold: []string{why}})
	if len(r.Warnings) == 0 || r.Warnings[0] != why {
		t.Fatalf("warnings %q, want %q first", r.Warnings, why)
	}
	if r.Summary.Unused+r.Summary.Redundant > 0 || len(r.RemovableBindings)+len(r.Risks.Remove)+len(r.Risks.Narrow) > 0 {
		t.Errorf("a held report proposes: summary %+v, %d removable bindings, %d remove and %d narrow rows",
			r.Summary, len(r.RemovableBindings), len(r.Risks.Remove), len(r.Risks.Narrow))
	}
	var md bytes.Buffer
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	if first := strings.Index(md.String(), "> **Warning:**"); first < 0 || !strings.HasPrefix(md.String()[first:], "> **Warning:** "+why) {
		t.Errorf("the Markdown report does not warn of the hold first:\n%s", md.String())
	}
}

// A log without a kind of request, as an audit policy for writes alone leaves
// it, is a warning. One with no request at all has its own message.
func TestUnseenRequestsAreAWarning(t *testing.T) {
	writes := rbac.Window{Cluster: "c", EventsSeen: 7, EventsCounted: 7}
	noWatch := rbactest.Heard(writes)
	delete(noWatch.Seen, "verb:watch")
	for _, c := range []struct {
		name string
		w    rbac.Window
		want string
	}{
		{"writes alone", writes, "No get, list, watch request was recorded from anyone in the window, so permissions to get, list, watch read Unobservable."},
		{"no watch", noWatch, "No watch request was recorded from anyone in the window, so permissions to watch read Unobservable."},
		{"all kinds", rbactest.Heard(writes), ""},
		{"nothing", rbac.Window{Cluster: "c"}, ""},
	} {
		got := strings.Join(Build(analyze.Result{Window: c.w}, time.Time{}).Warnings, "\n")
		if !strings.HasPrefix(got, c.want) || (got == "") != (c.want == "") {
			t.Errorf("%s: warnings %q, want %q", c.name, got, c.want)
		}
	}
}

// The lag is the time RBAC was read less the log's end: at the limit there
// is none to report, past it the reason names the end, the lag and a limit
// that accepts it. A window that ends after the read, or a limit of zero,
// has none.
func TestAuditLag(t *testing.T) {
	end := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	w := rbac.Window{End: end}
	cases := []struct {
		read  time.Duration
		limit time.Duration
		want  string
	}{
		{15 * time.Minute, 15 * time.Minute, ""},
		{-time.Hour, 15 * time.Minute, ""},
		{24 * time.Hour, 0, ""},
		{40 * time.Second, 30 * time.Second, "The audit log ends at Dec 10 10:00 UTC, 40s before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag 1h to accept that"},
		{24 * time.Hour, 15 * time.Minute, "The audit log ends at Dec 10 10:00 UTC, 24h before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag 25h to accept that"},
	}
	for _, c := range cases {
		if got := AuditLag(w, end.Add(c.read), c.limit); got != c.want {
			t.Errorf("read %s after the end, limit %s: %q, want %q", c.read, c.limit, got, c.want)
		}
	}
	if got := AuditLag(rbac.Window{}, end, time.Minute); got != "" {
		t.Errorf("no events: %q", got)
	}
}

// While part of the window is dated by the objects' own times alone, the
// report says which part, what ended it, and how many Unused rest on it.
func TestDatingNamesTheUndatedPart(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(day int, by rbac.DatedBy) rbac.Date { return rbac.Date{At: start.AddDate(0, 0, day), By: by} }
	unused := func(n int) []rbac.Finding {
		f := rbac.Finding{Grant: rbac.Grant{Subject: rbac.Subject{Kind: rbac.KindUser, Name: "a"}}, Verdict: rbac.Unused,
			Permissions: []rbac.Permission{{Verb: "get", Resource: "pods", Verdict: rbac.Used}, {Verb: "list", Resource: "pods", Verdict: rbac.Unobservable, Reason: "r"}}}
		for range n {
			f.Permissions = append(f.Permissions, rbac.Permission{Verb: "watch", Resource: "pods", Verdict: rbac.Unused})
		}
		return []rbac.Finding{f}
	}
	const (
		many   = "The 2 permissions that read Unused rest on the managedFields time of their roles and bindings for "
		first  = "the part of the window before Dec 3 00:00 UTC, when a collector first read this cluster's RBAC"
		older  = ". A later write can set that time back, so such a permission may be newer than it reads."
		around = ". A permission removed and added back in it may be newer than it reads."
	)
	for name, tc := range map[string]struct {
		d    analyze.Dating
		n    int
		want string
		none bool
	}{
		"no history":                 {n: 2, none: true},
		"known for the whole window": {d: analyze.Dating{From: at(-9, rbac.ByRead), Unbroken: at(-1, rbac.ByUnread)}, n: 2, none: true},
		"first read": {d: analyze.Dating{From: at(2, rbac.ByRead), Unbroken: at(2, rbac.ByRead)}, n: 2,
			want: many + first + older},
		"one": {d: analyze.Dating{From: at(2, rbac.ByRead), Unbroken: at(2, rbac.ByRead)}, n: 1,
			want: "The 1 permission that reads Unused rests on the managedFields time of its role and binding for " + first + older},
		"a stretch": {d: analyze.Dating{From: at(-9, rbac.ByRead), Unbroken: at(4, rbac.ByUnread)}, n: 2,
			want: many + "a stretch that ended at Dec 5 00:00 UTC, in which no collector read this cluster's RBAC" + around},
		"both": {d: analyze.Dating{From: at(2, rbac.ByRead), Unbroken: at(4, rbac.ByUnread)}, n: 2,
			want: many + first + ", and for a stretch that ended at Dec 5 00:00 UTC, in which no collector read this cluster's RBAC" + older},
		"a collector that stopped": {d: analyze.Dating{From: at(-9, rbac.ByRead), Unbroken: rbac.Date{By: rbac.ByReader}, Gap: 17*time.Minute + 30*time.Second}, n: 2,
			want: many + "the time since the collector's last read, which is longer ago than 17m" + around},
		"a clock that went back": {d: analyze.Dating{From: at(-9, rbac.ByRead), Unbroken: rbac.Date{By: rbac.ByReader}}, n: 2,
			want: many + "the time since the collector's last read, which is dated after the database's own time" + around},
		"nothing unused": {d: analyze.Dating{From: at(2, rbac.ByRead), Unbroken: at(2, rbac.ByRead)}},
	} {
		t.Run(name, func(t *testing.T) {
			r := Build(analyze.Result{Window: rbactest.Heard(rbac.Window{Start: start, End: start.AddDate(0, 0, 7)}), Findings: unused(tc.n), Dating: tc.d}, start)
			if tc.none != (r.Dating == nil) {
				t.Fatalf("dating %+v, want none: %v", r.Dating, tc.none)
			}
			if d := r.Dating; d != nil && *d != (Dating{From: tc.d.From, Unbroken: tc.d.Unbroken, Weak: tc.n}) {
				t.Errorf("dating %+v of %+v, want %d weak", d, tc.d, tc.n)
			}
			var got string
			for _, line := range r.Confidence {
				if strings.Contains(line, "managedFields time of") {
					got = line
				}
			}
			if got != tc.want {
				t.Errorf("confidence:\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// Permissions too young to judge get one line, which does not send the reader
// to a threshold that a log this short cannot meet, and none under a
// threshold.
func TestYoungLine(t *testing.T) {
	const after = " A report without --idle reads the whole window, where that never ends: "
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		young, days int
		idle        time.Duration
		want        string
	}{
		{0, 41, 0, ""},
		{12, 41, 0, "12 permissions read Unobservable because their role, binding or ServiceAccount was created or changed inside the 41d window." + after + "pass --idle 168h to judge the last 7 days alone."},
		{1, 2, 0, "1 permission reads Unobservable because its role, binding or ServiceAccount was created or changed inside the 2d window." + after + "once the log covers 7 days, pass --idle 168h to judge the last 7 days alone."},
		{12, 41, 7 * 24 * time.Hour, ""},
	} {
		w := rbactest.Heard(rbac.Window{Cluster: "c", Start: start, End: start.AddDate(0, 0, c.days), EventsSeen: 1})
		var got []string
		for _, line := range Build(analyze.Result{Window: w, Young: c.young, Idle: c.idle}, start).Confidence {
			if strings.Contains(line, "was created or changed") {
				got = append(got, line)
			}
		}
		if s := strings.Join(got, "\n"); s != c.want {
			t.Errorf("%+v:\n got %q\nwant %q", c, s, c.want)
		}
	}
}

// The line on the audit policy says whether one is known, and since when.
func TestConfidenceOnTheAuditPolicy(t *testing.T) {
	at := func(day int) time.Time { return time.Date(2026, 12, day, 10, 0, 0, 0, time.UTC) }
	collected := func(first, last int) rbac.AuditPolicy {
		return rbac.AuditPolicy{First: at(first), Last: at(last), Policy: "x"}
	}
	const doubts, since = "What the audit policy may keep out of it reads Unobservable, with the rule that does.", " The policy is known since Dec 4 10:00 UTC; what an earlier one skipped looks unused."
	for name, tc := range map[string]struct {
		policies []rbac.AuditPolicy
		want     string
	}{
		"none":                      {nil, "anything it skips looks unused. Give the policy to collect with --audit-policy-file"},
		"given to the reader":       {[]rbac.AuditPolicy{{Policy: "x"}}, doubts},
		"from the start":            {[]rbac.AuditPolicy{collected(1, 8)}, doubts},
		"from before the start":     {[]rbac.AuditPolicy{collected(1, 3), collected(4, 8)}, doubts},
		"later":                     {[]rbac.AuditPolicy{collected(4, 6), collected(6, 8)}, doubts + since},
		"later, and one was given":  {[]rbac.AuditPolicy{collected(4, 8), {Policy: "x"}}, doubts},
		"all before, the last held": {[]rbac.AuditPolicy{collected(1, 1)}, doubts},
	} {
		got := confidence(rbac.Window{Start: at(2), End: at(8), AuditPolicies: tc.policies}, analyze.Dating{}, rbac.Workloads{})[1]
		if !strings.HasSuffix(got, tc.want) && (tc.policies != nil || !strings.Contains(got, tc.want)) {
			t.Errorf("%s: %q, want %q at its end", name, got, tc.want)
		}
	}
	r := Build(analyze.Result{Masks: []rbac.Subject{{Kind: rbac.KindServiceAccount, Namespace: "argocd", Name: "controller"}}}, at(9))
	if line := strings.Join(r.Confidence, "\n"); !strings.Contains(line, "ServiceAccount:argocd/controller may act as anyone") {
		t.Errorf("confidence %q does not name who may act as anyone", line)
	}
}

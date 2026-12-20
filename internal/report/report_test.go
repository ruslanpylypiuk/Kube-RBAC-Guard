package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fixtureReport(t *testing.T) Report {
	t.Helper()
	return fixtureReportWith(t, analyze.Options{})
}

func fixtureReportWith(t *testing.T, opts analyze.Options) Report {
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
	res := analyze.Analyze(snap, in.Usage, in.Window, opts)
	return Build(res, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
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

func TestGoldenMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, fixtureReport(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.golden.md", buf.Bytes())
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
	got := strings.Join(confidence(rbac.Window{WebhookBatches: rbac.WebhookBatches{Rejected: 2}}), "\n")
	if strings.Contains(got, "does not retry") || !strings.Contains(got, "2 distinct webhook batches were rejected") ||
		!strings.Contains(got, "retries") {
		t.Fatalf("confidence:\n%s", got)
	}
}

// A delivery refused with 429 is retried; one refused every time is dropped.
func TestConfidenceWebhookThrottled(t *testing.T) {
	got := strings.Join(confidence(rbac.Window{WebhookBatches: rbac.WebhookBatches{Throttled: 3}}), "\n")
	if !strings.Contains(got, "3 webhook deliveries were refused with 429") {
		t.Fatalf("confidence:\n%s", got)
	}
}

// A binding says which of itself and its role Kubernetes maintains, and a
// binding that has neither carries no managed field at all.
func TestManagedBindings(t *testing.T) {
	snap, err := kube.ParseSnapshot([]byte(`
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
	w := rbac.Window{Cluster: "kind", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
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
		snap, err := kube.ParseSnapshot([]byte(fmt.Sprintf(roles, namespace, group)))
		if err != nil {
			t.Fatal(err)
		}
		w := rbac.Window{Cluster: "kind", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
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
			w := rbac.Window{Cluster: "c", Start: start, End: start.Add(c.d), ObservedFrom: observedFrom, EventsSeen: 1}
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

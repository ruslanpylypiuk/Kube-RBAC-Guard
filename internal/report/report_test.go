package report

import (
	"bytes"
	"encoding/json"
	"flag"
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
	if strings.Contains(got, "does not retry") || !strings.Contains(got, "2 distinct webhook batch(es) were rejected") ||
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

package source_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func lines(t *testing.T) [][]byte {
	t.Helper()
	f, err := os.Open("../audit/testdata/kind-events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out
}

func collectInto(t *testing.T, st store.Writer, id string, src collect.Source, wire func(*collect.Collector)) {
	t.Helper()
	c := collect.New(collect.Config{Cluster: "kind", SourceID: id, FlushInterval: time.Hour}, st)
	if wire != nil {
		wire(c)
	}
	if err := c.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
}

// readBack returns the usage and the window of cluster kind in the database.
func readBack(t *testing.T, path string) ([]rbac.Usage, rbac.Window) {
	t.Helper()
	r, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	us, w, err := r.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return us, w
}

// The same events read from a file and from CloudWatch Logs envelopes, some
// of them late enough for the late pass and read by a second run, give the
// same usage and counts.
func TestEKSCountsEqualTheFileSource(t *testing.T) {
	ls := lines(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	var file []byte
	for _, l := range ls {
		file = append(append(file, l...), '\n')
	}
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	fileStore, err := store.Open(filepath.Join(dir, "file.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer fileStore.Close()
	fs := &source.File{Path: path}
	collectInto(t, fileStore, fs.ID(), fs, nil)

	var recs []source.Record
	var last time.Time
	for i, l := range ls {
		ev, _ := decodeForTest(l)
		at := ev.StageTimestamp.Time
		late := 20 * time.Second
		if i%7 == 3 {
			late = 20 * time.Minute
		}
		recs = append(recs, source.Record{ID: string(rune('a'+i%26)) + ev.StageTimestamp.Format(time.RFC3339Nano) + string(ev.AuditID),
			Time: at.UnixMilli(), Arrived: at.Add(late).UnixMilli(), Message: string(l)})
		if at.After(last) {
			last = at
		}
	}
	cw, set := source.NewTestCloudWatch(t, recs)
	eksStore, err := store.Open(filepath.Join(dir, "eks.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer eksStore.Close()
	// Run 1 reads the head pass; run 2, after the late pass's hour, the rest.
	for _, now := range []time.Time{last.Add(10 * time.Minute), last.Add(2 * time.Hour)} {
		now := now
		set(now)
		src := &source.Cloud{ID: cw.ID(), Search: cw, Lateness: source.Lateness{Settle: 5 * time.Minute, Late: time.Hour, Margin: 2 * time.Minute},
			Since: 7 * 24 * time.Hour, QuietGap: 10 * time.Minute, Clock: func() time.Time { return now }}
		collectInto(t, eksStore, src.ID, src, func(c *collect.Collector) { src.Gap, src.Advance = c.RecordGap, c.Advance })
	}

	fileU, fileW := readBack(t, filepath.Join(dir, "file.db"))
	eksU, eksW := readBack(t, filepath.Join(dir, "eks.db"))
	if !reflect.DeepEqual(fileU, eksU) {
		t.Fatalf("usage differs\nfile %d rows\neks  %d rows", len(fileU), len(eksU))
	}
	if fileW.EventsSeen != eksW.EventsSeen || fileW.EventsCounted != eksW.EventsCounted || fileW.EventsDenied != eksW.EventsDenied ||
		fileW.EventsMalformed != eksW.EventsMalformed || !fileW.Start.Equal(eksW.Start) || !fileW.End.Equal(eksW.End) ||
		!reflect.DeepEqual(fileW.Seen, eksW.Seen) {
		t.Fatalf("window differs\nfile %+v\neks  %+v", fileW, eksW)
	}
	if eksW.Settled.Before(eksW.End) || !reflect.DeepEqual(eksW.Sources, []string{"eks:us-west-2//aws/eks/demo/cluster"}) {
		t.Errorf("eks window: settled %s, end %s, sources %v", eksW.Settled, eksW.End, eksW.Sources)
	}
	// The fixture's log falls silent after its last event, so the quiet
	// detector reports the hour after it; nothing inside the data is a gap,
	// and no idle gap appears for the downtime between the runs.
	for _, g := range eksW.Gaps {
		if g.Class != "" || g.From.Before(eksW.End) || !strings.HasPrefix(g.Msg, "no audit records were found") {
			t.Errorf("unexpected gap %+v", g)
		}
	}
}

func decodeForTest(l []byte) (*auditv1.Event, bool) {
	var ev auditv1.Event
	err := jsonUnmarshal(l, &ev)
	return &ev, err == nil
}

// A cut line counts: the window counts it as truncated, and its request is
// in the usage with the record's time.
func TestEKSTruncatedLine(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	cut := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"t-1","stage":"ResponseComplete",` +
		`"requestURI":"/api/v1/namespaces/demo/configmaps","verb":"create","user":{"username":"arn:aws:sts::111122223333:assumed-role/Deployer/ci",` +
		`"groups":["system:authenticated"]},"objectRef":{"resource":"configmaps","namespace":"demo","apiVersion":"v1"},` +
		`"responseStatus":{"metadata":{},"code":201},"requestObject":{"kind":"ConfigMap","data":{"big":"aaaaaaaa`
	cw, set := source.NewTestCloudWatch(t, []source.Record{{ID: "1", Time: at.UnixMilli(), Arrived: at.Add(time.Second).UnixMilli(), Message: cut}})
	now := at.Add(2 * time.Hour)
	set(now)
	path := filepath.Join(t.TempDir(), "eks.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src := &source.Cloud{ID: cw.ID(), Search: cw, Lateness: source.Lateness{Settle: 5 * time.Minute, Late: time.Hour, Margin: 2 * time.Minute},
		Since: 24 * time.Hour, Clock: func() time.Time { return now }}
	collectInto(t, st, src.ID, src, func(c *collect.Collector) { src.Gap, src.Advance = c.RecordGap, c.Advance })
	us, w := readBack(t, path)
	if w.EventsTruncated != 1 || w.EventsCounted != 1 || w.EventsMalformed != 0 || len(us) != 1 || us[0].Verb != "create" ||
		us[0].Resource != "configmaps" || !us[0].LastSeen.Equal(at) ||
		us[0].Subject != (rbac.Subject{Kind: rbac.KindUser, Name: "arn:aws:sts::111122223333:assumed-role/Deployer/ci"}) {
		t.Fatalf("window %+v\nusage %+v", w, us)
	}
}

var jsonUnmarshal = json.Unmarshal

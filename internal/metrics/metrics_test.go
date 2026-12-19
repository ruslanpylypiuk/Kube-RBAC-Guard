package metrics_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/metrics"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

type scrape map[string]*dto.MetricFamily

func scrapeMetrics(t *testing.T, h http.Handler) scrape {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return fams
}

// value returns the sample of family name whose label (if given) has value.
func (s scrape) value(t *testing.T, name string, label ...string) float64 {
	t.Helper()
	f, ok := s[name]
	if !ok {
		t.Fatalf("metric %s missing", name)
	}
	for _, m := range f.GetMetric() {
		if len(label) == 2 && !hasLabel(m, label[0], label[1]) {
			continue
		}
		switch {
		case m.Counter != nil:
			return m.Counter.GetValue()
		case m.Gauge != nil:
			return m.Gauge.GetValue()
		case m.Histogram != nil:
			return float64(m.Histogram.GetSampleCount())
		}
	}
	t.Fatalf("metric %s%v missing", name, label)
	return 0
}

func hasLabel(m *dto.Metric, name, value string) bool {
	for _, l := range m.GetLabel() {
		if l.GetName() == name && l.GetValue() == value {
			return true
		}
	}
	return false
}

func openStore(t *testing.T) *store.SQLite {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "kbg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// fixture is the recorded kind log plus one line that is not an event.
func fixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../audit/testdata/kind-events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, append(data, "not an event\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertWindow(t *testing.T, s scrape, w rbac.Window) {
	t.Helper()
	counted := s.value(t, "kuberbacguard_events_total", "result", "counted")
	denied := s.value(t, "kuberbacguard_events_total", "result", "denied")
	skipped := s.value(t, "kuberbacguard_events_total", "result", "skipped")
	unauthenticated := s.value(t, "kuberbacguard_events_total", "result", "unauthenticated")
	malformed := s.value(t, "kuberbacguard_events_total", "result", "malformed")
	if counted != float64(w.EventsCounted) || denied != float64(w.EventsDenied) || malformed != float64(w.EventsMalformed) ||
		unauthenticated != float64(w.EventsUnauthenticated) || counted+denied+skipped+unauthenticated != float64(w.EventsSeen) {
		t.Errorf("events counted %v denied %v skipped %v unauthenticated %v malformed %v, window %+v",
			counted, denied, skipped, unauthenticated, malformed, w)
	}
	ok, failed := s.value(t, "kuberbacguard_flush_total", "result", "ok"), s.value(t, "kuberbacguard_flush_total", "result", "error")
	if ok < 1 || failed != 0 || s.value(t, "kuberbacguard_flush_duration_seconds") != ok+failed {
		t.Errorf("flushes ok %v error %v", ok, failed)
	}
	if s.value(t, "kuberbacguard_pending_keys") != 0 || s.value(t, "kuberbacguard_last_flush_timestamp_seconds") <= 0 {
		t.Errorf("pending keys or last flush wrong after the final flush")
	}
}

func TestFileRunMetricsEqualWindow(t *testing.T) {
	st := openStore(t)
	m := metrics.New()
	src := &source.File{Path: fixture(t)}
	c := collect.New(collect.Config{Cluster: "kind", SourceID: src.ID(), Observer: m}, st)
	if err := c.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	_, w, err := st.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	if w.EventsCounted == 0 || w.EventsMalformed != 1 {
		t.Fatalf("degenerate fixture: %+v", w)
	}
	assertWindow(t, scrapeMetrics(t, m.Handler(c.Err)), w)
}

func TestWebhookRunMetricsEqualWindow(t *testing.T) {
	data, err := os.ReadFile("../audit/testdata/kind-events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	list := func(items []string) []byte {
		return []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + strings.Join(items, ",") + `]}`)
	}

	st := openStore(t)
	m := metrics.New()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &source.Webhook{Listener: ln, Answered: m.WebhookBatch, Redelivered: m.Redelivered}
	c := collect.New(collect.Config{Cluster: "kind", SourceID: w.ID(), Observer: m, FlushInterval: time.Hour}, st)
	w.Commit, w.Batch = c.Flush, c.RecordBatch
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, w) }()

	url := "http://" + ln.Addr().String() + "/"
	for _, body := range [][]byte{list(lines[:5]), list(lines[:5]), list(append(lines[5:], `"not an event"`)), []byte(`{"kind":`)} {
		req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		req.Close = true
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, win, err := st.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	s := scrapeMetrics(t, m.Handler(c.Err))
	assertWindow(t, s, win)
	if got := s.value(t, "kuberbacguard_events_total", "result", "redelivered"); got != 5 {
		t.Errorf("redelivered events %v, want the 5 of the batch sent twice", got)
	}
	if got := s.value(t, "kuberbacguard_webhook_batches_total", "code", "200"); got != float64(win.WebhookBatches.Received) || got != 3 {
		t.Errorf("200 batches %v, window %+v", got, win.WebhookBatches)
	}
	if got := s.value(t, "kuberbacguard_webhook_batches_total", "code", "400"); got != float64(win.WebhookBatches.Rejected) || got != 1 {
		t.Errorf("400 batches %v, window %+v", got, win.WebhookBatches)
	}
}

func TestSourceMetrics(t *testing.T) {
	m := metrics.New()
	for _, code := range []string{"ok", "ok", "ThrottlingException", "ok"} {
		m.SourceRequest(code)
	}
	m.SourceLag(5*time.Minute + 3*time.Second)
	s := scrapeMetrics(t, m.Handler(func() error { return nil }))
	if got := s.value(t, "kuberbacguard_source_requests_total", "code", "ok"); got != 3 {
		t.Errorf("ok requests %v", got)
	}
	if got := s.value(t, "kuberbacguard_source_requests_total", "code", "ThrottlingException"); got != 1 {
		t.Errorf("throttled requests %v", got)
	}
	if got := s.value(t, "kuberbacguard_source_lag_seconds"); got != 303 {
		t.Errorf("lag %v", got)
	}
}

// A gauge that only one mode can measure is absent until it is measured, so
// no other mode reads as having no lag or an expired certificate. Counters
// start at zero.
func TestModeMetricsAppearOnceMeasured(t *testing.T) {
	m := metrics.New()
	s := scrapeMetrics(t, m.Handler(func() error { return nil }))
	for _, name := range []string{"kuberbacguard_source_lag_seconds", "kuberbacguard_webhook_certificate_expiry_timestamp_seconds"} {
		if _, ok := s[name]; ok {
			t.Errorf("%s exported before it was measured", name)
		}
	}
	if s.value(t, "kuberbacguard_webhook_tls_handshake_errors_total") != 0 || s.value(t, "kuberbacguard_events_total", "result", "redelivered") != 0 {
		t.Error("counters do not start at zero")
	}
	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	m.SourceLag(time.Minute)
	m.WebhookCertificate(expires)
	m.TLSHandshakeFailed()
	s = scrapeMetrics(t, m.Handler(func() error { return nil }))
	if s.value(t, "kuberbacguard_source_lag_seconds") != 60 ||
		s.value(t, "kuberbacguard_webhook_certificate_expiry_timestamp_seconds") != float64(expires.Unix()) ||
		s.value(t, "kuberbacguard_webhook_tls_handshake_errors_total") != 1 {
		t.Error("measured values not exported")
	}
}

type brokenStore struct{ *store.SQLite }

func (brokenStore) Flush(context.Context, []rbac.Usage, rbac.Window, rbac.Cursor) error {
	return errors.New("disk full")
}

func TestHealthzReportsAFailedStore(t *testing.T) {
	m := metrics.New()
	src := &source.File{Path: fixture(t)}
	c := collect.New(collect.Config{Cluster: "kind", SourceID: src.ID(), Observer: m}, brokenStore{openStore(t)})
	srv := httptest.NewServer(m.Handler(c.Err))
	defer srv.Close()
	get := func() int {
		resp, err := http.Get(srv.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("healthz before the run = %d", code)
	}
	if err := c.Run(context.Background(), src); err == nil {
		t.Fatal("run with a failing store succeeded")
	}
	if code := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("healthz after a failed flush = %d", code)
	}
	if got := scrapeMetrics(t, m.Handler(c.Err)).value(t, "kuberbacguard_flush_total", "result", "error"); got != 1 {
		t.Fatalf("flush errors = %v", got)
	}
}

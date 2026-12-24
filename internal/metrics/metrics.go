// Package metrics exposes the collector's health as Prometheus metrics and a
// /healthz endpoint, served on a listener separate from the webhook.
package metrics

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Event results, matching the window counters: counted, denied, skipped and
// unauthenticated add up to eventsSeen, malformed to eventsMalformed. redelivered events are
// dropped before they are read, so no window counter has them.
var eventResults = []string{"counted", "denied", "skipped", "unauthenticated", "malformed", "redelivered"}

// Results of a read of the cluster's RBAC, those of store.ReadResult.
var readResults = []string{"folded", "unchanged", "dropped", "failed"}

type Metrics struct {
	reg                *prometheus.Registry
	events             *prometheus.CounterVec
	flushes            *prometheus.CounterVec
	flushDuration      prometheus.Histogram
	lastFlush          prometheus.Gauge
	pendingKeys        prometheus.Gauge
	rbacReads          *prometheus.CounterVec
	webhookBatches     *prometheus.CounterVec
	tlsHandshakeErrors prometheus.Counter
	// certExpiry and sourceLag have no labels and no value until measured,
	// so a mode that cannot measure them does not export a misleading 0.
	certExpiry     *prometheus.GaugeVec
	sourceRequests *prometheus.CounterVec
	sourceLag      *prometheus.GaugeVec
}

func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_events_total",
			Help: "Audit events by result: counted, denied, skipped (a later stage of a request already read, or no request), " +
				"unauthenticated (failed authentication, so no authorizer saw it) or malformed, and redelivered (webhook events " +
				"delivered before, dropped unread).",
		}, []string{"result"}),
		flushes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_flush_total",
			Help: "Store flushes by result: ok or error.",
		}, []string{"result"}),
		flushDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "kuberbacguard_flush_duration_seconds",
			Help:    "Time to commit one flush to the store.",
			Buckets: prometheus.ExponentialBuckets(0.001, 4, 8),
		}),
		lastFlush: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kuberbacguard_last_flush_timestamp_seconds",
			Help: "Unix time of the last successful flush.",
		}),
		pendingKeys: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kuberbacguard_pending_keys",
			Help: "Distinct accesses aggregated in memory and not yet flushed.",
		}),
		rbacReads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_rbac_reads_total",
			Help: "Reads of the cluster's RBAC by what they did to its history: folded (the read changed it), unchanged, " +
				"dropped (another collector's read was later) or failed (the RBAC was not read, or the history not kept).",
		}, []string{"result"}),
		webhookBatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_webhook_batches_total",
			Help: "Webhook requests by HTTP status code answered.",
		}, []string{"code"}),
		tlsHandshakeErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "kuberbacguard_webhook_tls_handshake_errors_total",
			Help: "Webhook connections whose TLS handshake failed, such as a caller that does not trust the certificate.",
		}),
		certExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "kuberbacguard_webhook_certificate_expiry_timestamp_seconds",
			Help: "Unix time the webhook's serving certificate expires (webhook mode with TLS).",
		}, nil),
		sourceRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_source_requests_total",
			Help: "Log service requests (eks mode) by result: ok, a throttling or server error code, transport, or error.",
		}, []string{"code"}),
		sourceLag: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "kuberbacguard_source_lag_seconds",
			Help: "How far the head pass trails the log service's clock (eks mode); about --settle when keeping up.",
		}, nil),
	}
	m.reg.MustRegister(m.events, m.flushes, m.flushDuration, m.lastFlush, m.pendingKeys, m.rbacReads, m.webhookBatches, m.tlsHandshakeErrors,
		m.certExpiry, m.sourceRequests, m.sourceLag, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, r := range eventResults {
		m.events.WithLabelValues(r)
	}
	for _, r := range readResults {
		m.rbacReads.WithLabelValues(r)
	}
	m.flushes.WithLabelValues("ok")
	m.flushes.WithLabelValues("error")
	return m
}

func (m *Metrics) Event(result string) { m.events.WithLabelValues(result).Inc() }

func (m *Metrics) Flushed(took time.Duration, err error) {
	m.flushDuration.Observe(took.Seconds())
	if err != nil {
		m.flushes.WithLabelValues("error").Inc()
		return
	}
	m.flushes.WithLabelValues("ok").Inc()
	m.lastFlush.SetToCurrentTime()
}

func (m *Metrics) PendingKeys(n int) { m.pendingKeys.Set(float64(n)) }

func (m *Metrics) RBACRead(result string) { m.rbacReads.WithLabelValues(result).Inc() }

func (m *Metrics) WebhookBatch(code int) { m.webhookBatches.WithLabelValues(strconv.Itoa(code)).Inc() }

func (m *Metrics) SourceRequest(code string) { m.sourceRequests.WithLabelValues(code).Inc() }

func (m *Metrics) SourceLag(d time.Duration) { m.sourceLag.WithLabelValues().Set(d.Seconds()) }

func (m *Metrics) Redelivered(n int) { m.events.WithLabelValues("redelivered").Add(float64(n)) }

func (m *Metrics) TLSHandshakeFailed() { m.tlsHandshakeErrors.Inc() }

func (m *Metrics) WebhookCertificate(notAfter time.Time) {
	m.certExpiry.WithLabelValues().Set(float64(notAfter.Unix()))
}

// Handler serves /metrics, and /healthz, which answers 503 while healthy
// returns an error.
func (m *Metrics) Handler(healthy func() error) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if err := healthy(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// Start serves h on addr in the background. The returned stop shuts it down.
func Start(addr string, h http.Handler) (net.Addr, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics %s: %v", addr, err)
		}
	}()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
	}
	return ln.Addr(), stop, nil
}

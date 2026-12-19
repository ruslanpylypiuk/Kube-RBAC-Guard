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

// Event results, matching the window counters: counted, denied and skipped
// add up to eventsSeen, malformed to eventsMalformed.
var eventResults = []string{"counted", "denied", "skipped", "malformed"}

type Metrics struct {
	reg            *prometheus.Registry
	events         *prometheus.CounterVec
	flushes        *prometheus.CounterVec
	flushDuration  prometheus.Histogram
	lastFlush      prometheus.Gauge
	pendingKeys    prometheus.Gauge
	webhookBatches *prometheus.CounterVec
	sourceRequests *prometheus.CounterVec
	sourceLag      prometheus.Gauge
}

func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_events_total",
			Help: "Audit events read, by result: counted, denied, skipped (other stages, duplicates) or malformed.",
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
		webhookBatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_webhook_batches_total",
			Help: "Webhook requests by HTTP status code answered.",
		}, []string{"code"}),
		sourceRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kuberbacguard_source_requests_total",
			Help: "Log service requests (eks mode) by result: ok, a throttling or server error code, transport, or error.",
		}, []string{"code"}),
		sourceLag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kuberbacguard_source_lag_seconds",
			Help: "How far the head pass trails the log service's clock (eks mode); about --settle when keeping up.",
		}),
	}
	m.reg.MustRegister(m.events, m.flushes, m.flushDuration, m.lastFlush, m.pendingKeys, m.webhookBatches, m.sourceRequests, m.sourceLag,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, r := range eventResults {
		m.events.WithLabelValues(r)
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

func (m *Metrics) WebhookBatch(code int) { m.webhookBatches.WithLabelValues(strconv.Itoa(code)).Inc() }

func (m *Metrics) SourceRequest(code string) { m.sourceRequests.WithLabelValues(code).Inc() }

func (m *Metrics) SourceLag(d time.Duration) { m.sourceLag.Set(d.Seconds()) }

func (m *Metrics) Redelivered(int) {}

func (m *Metrics) TLSHandshakeFailed() {}

func (m *Metrics) WebhookCertificate(time.Time) {}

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

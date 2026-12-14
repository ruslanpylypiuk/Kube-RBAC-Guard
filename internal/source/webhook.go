package source

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Webhook receives the API server's audit webhook backend
// (--audit-webhook-config-file): audit.k8s.io/v1 EventLists POSTed over
// HTTP(S). A batch is answered 200 only after Commit reports its events
// stored, so a batch is never acknowledged and then lost. The API server
// retries every non-2xx answer, 400 and 413 included, about five times over
// about 80 seconds, then drops the batch.
type Webhook struct {
	// Listen is the address to serve on, unless Listener is set.
	Listen   string
	Listener net.Listener
	// CertFile and KeyFile serve HTTPS. With both empty the webhook serves
	// plain HTTP, which the caller must have been asked for explicitly.
	CertFile, KeyFile string
	// MaxBodyBytes caps a request body; a larger one gets 413. Default 32 MiB.
	MaxBodyBytes int64
	// DedupeCapacity bounds the recently delivered (request, stage) pairs used
	// to drop redelivered events. Eviction can only double-count an event,
	// never drop one. Default 65536.
	DedupeCapacity int
	// Commit returns nil once everything emitted so far is durably stored.
	Commit func(ctx context.Context) error
	// Batch, when set, is told about every POSTed EventList: accepted ones
	// before Commit, rejected ones before their 4xx. A rejected body that
	// was already rejected recently is a retry and is not reported again.
	Batch func(accepted bool)
	// Answered, when set, is told the status code of every response.
	Answered func(code int)
	Logf     func(format string, args ...any)
}

const (
	defaultMaxBodyBytes   = 32 << 20
	defaultDedupeCapacity = 65536
	rejectedCapacity      = 1024
)

func (w *Webhook) ID() string { return "webhook" }

func (w *Webhook) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

// Run serves until ctx is cancelled, then stops accepting requests and waits
// for the ones in flight. The cursor is unused: the sender keeps undelivered
// batches, not the receiver.
func (w *Webhook) Run(ctx context.Context, _ rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error {
	if w.Commit == nil {
		return errors.New("webhook: Commit is required")
	}
	srv := &http.Server{
		Handler:           w.handler(emit),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	scheme := "http"
	if w.CertFile != "" || w.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(w.CertFile, w.KeyFile)
		if err != nil {
			return fmt.Errorf("webhook: load TLS key pair: %w", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		scheme = "https"
	}
	ln := w.Listener
	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", w.Listen); err != nil {
			return fmt.Errorf("webhook: %w", err)
		}
	}
	errc := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	w.logf("receiving audit webhook batches on %s://%s", scheme, ln.Addr())

	select {
	case err := <-errc:
		return fmt.Errorf("webhook: %w", err)
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		return fmt.Errorf("webhook: shutdown: %w", err)
	}
	return nil
}

type webhookHandler struct {
	w    *Webhook
	emit func(*auditv1.Event, rbac.Cursor) error
	// mu makes checking, emitting and marking a batch's events atomic, so a
	// concurrent redelivery that finds them marked commits after they were
	// emitted.
	mu   sync.Mutex
	seen *recent
	// rejected holds hashes of recently rejected bodies, so the sender's
	// retries of one bad batch are reported once.
	rejected *recent
}

func (w *Webhook) handler(emit func(*auditv1.Event, rbac.Cursor) error) http.Handler {
	capacity := w.DedupeCapacity
	if capacity <= 0 {
		capacity = defaultDedupeCapacity
	}
	return &webhookHandler{w: w, emit: emit, seen: newRecent(capacity), rejected: newRecent(rejectedCapacity)}
}

func (h *webhookHandler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	code, err := h.handle(rw, r)
	if h.w.Answered != nil {
		h.w.Answered(code)
	}
	if err == nil {
		rw.WriteHeader(code)
		return
	}
	if code == http.StatusMethodNotAllowed {
		rw.Header().Set("Allow", http.MethodPost)
	}
	http.Error(rw, err.Error(), code)
}

func (h *webhookHandler) handle(rw http.ResponseWriter, r *http.Request) (int, error) {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, errors.New("only POST is accepted")
	}
	limit := h.w.MaxBodyBytes
	if limit <= 0 {
		limit = defaultMaxBodyBytes
	}
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, limit))
	if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
		// A retry sends the same body, so its first limit bytes identify it.
		return h.reject(http.StatusRequestEntityTooLarge, body, fmt.Errorf("body over %d bytes", limit))
	}
	if err != nil {
		// The sender went away; it retries what it did not see acknowledged.
		return http.StatusBadRequest, fmt.Errorf("read body: %w", err)
	}
	events, err := decodeEventList(body)
	if err != nil {
		return h.reject(http.StatusBadRequest, body, err)
	}
	if h.w.Batch != nil {
		h.w.Batch(true)
	}
	if err := h.emitNew(events); err != nil {
		return http.StatusInternalServerError, err
	}
	// The commit must finish even if the sender gives up waiting: its events
	// are emitted, and a redelivery is acknowledged only after they commit.
	if err := h.w.Commit(context.WithoutCancel(r.Context())); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("events not stored: %w", err)
	}
	return http.StatusOK, nil
}

func (h *webhookHandler) reject(code int, body []byte, err error) (int, error) {
	sum := sha256.Sum256(body)
	key := strconv.Itoa(code) + "/" + string(sum[:])
	h.mu.Lock()
	retry := h.rejected.has(key)
	if !retry {
		h.rejected.add(key)
	}
	h.mu.Unlock()
	if retry {
		return code, err
	}
	if h.w.Batch != nil {
		h.w.Batch(false)
	}
	h.w.logf("rejected an audit batch with %d; the API server retries it, then drops it and its events: %v", code, err)
	return code, err
}

// emitNew emits the events of a batch that were not delivered before. An
// event is marked delivered only after it was emitted.
func (h *webhookHandler) emitNew(events []*auditv1.Event) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	cursor := rbac.Cursor{Source: h.w.ID()}
	for _, ev := range events {
		key := ""
		if id := requestID(ev); id != "" {
			key = id + "/" + string(ev.Stage)
			if h.seen.has(key) {
				continue
			}
		}
		if err := h.emit(ev, cursor); err != nil {
			return err
		}
		if key != "" {
			h.seen.add(key)
		}
	}
	return nil
}

func requestID(ev *auditv1.Event) string {
	if ev == nil {
		return ""
	}
	return audit.RequestID(ev)
}

// decodeEventList decodes an audit.k8s.io/v1 EventList. An item that does not
// decode as an event is returned as nil, so one bad event does not lose the
// batch.
func decodeEventList(body []byte) ([]*auditv1.Event, error) {
	var list struct {
		Kind       string            `json:"kind"`
		APIVersion string            `json:"apiVersion"`
		Items      []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode EventList: %w", err)
	}
	if list.Kind != "EventList" || list.APIVersion != auditv1.SchemeGroupVersion.String() {
		return nil, fmt.Errorf("want an %s EventList, got kind %q apiVersion %q", auditv1.SchemeGroupVersion, list.Kind, list.APIVersion)
	}
	events := make([]*auditv1.Event, len(list.Items))
	for i, raw := range list.Items {
		ev := &auditv1.Event{}
		if json.Unmarshal(raw, ev) == nil {
			events[i] = ev
		}
	}
	return events, nil
}

// recent is a bounded set that forgets its oldest key first.
type recent struct {
	keys []string
	next int
	set  map[string]struct{}
}

func newRecent(capacity int) *recent {
	return &recent{keys: make([]string, 0, capacity), set: make(map[string]struct{}, capacity)}
}

func (r *recent) has(key string) bool { _, ok := r.set[key]; return ok }

func (r *recent) add(key string) {
	if len(r.keys) < cap(r.keys) {
		r.keys = append(r.keys, key)
	} else {
		delete(r.set, r.keys[r.next])
		r.keys[r.next] = key
		r.next = (r.next + 1) % len(r.keys)
	}
	r.set[key] = struct{}{}
}

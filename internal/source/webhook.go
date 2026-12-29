package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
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
// tries a batch five times over about 90 seconds, whatever the non-2xx
// answer, 400 and 413 included, then drops it. The Retry-After of a 429 has
// it repeat each try, for about 4 minutes in all.
type Webhook struct {
	// Listen is the address to serve on, unless Listener is set.
	Listen   string
	Listener net.Listener
	// CertFile and KeyFile serve HTTPS, read again when either changes, so a
	// renewed certificate is served without a restart. With both empty the
	// webhook serves plain HTTP, which the caller must have been asked for
	// explicitly.
	CertFile, KeyFile string
	// ClientCAFile holds the CAs (PEM) one of which must have signed the
	// client certificate of a caller; it is read again when it changes. Empty
	// accepts any caller. It needs CertFile.
	ClientCAFile string
	// MaxBodyBytes caps a request body; a larger one gets 413. Default 2 MiB:
	// the API server's default batch of 400 events at Metadata level is
	// about 0.5 MiB.
	MaxBodyBytes int64
	// MaxConcurrent bounds the batches read and decoded at once, and with
	// MaxBodyBytes the memory they hold. A batch that finds no free slot
	// within BusyWait gets 429, which the API server retries. Defaults 4 and
	// 5s.
	MaxConcurrent int
	BusyWait      time.Duration
	// DedupeCapacity bounds the recently delivered (request, stage) pairs used
	// to drop redelivered events. Eviction can only double-count an event,
	// never drop one. Default 65536.
	DedupeCapacity int
	// Commit is called for every accepted batch once its events were emitted.
	// It returns nil once everything emitted so far is durably stored.
	Commit func(ctx context.Context) error
	// Rejected, when set, is told about every POSTed body refused for what it
	// holds, before its 4xx. One that was already rejected recently is a
	// retry and is not reported again.
	Rejected func()
	// Throttled, when set, is told about every delivery answered 429.
	Throttled func()
	// Answered, when set, is told the status code of every response.
	Answered func(code int)
	// Redelivered, when set, is told how many events of a batch were
	// delivered before and dropped.
	Redelivered func(n int)
	// HandshakeFailed, when set, is told about every failed TLS handshake,
	// such as a caller that does not trust the certificate, has none that
	// ClientCAFile signed or speaks plain HTTP. A connection closed before its handshake began is not one.
	HandshakeFailed func()
	// CertificateLoaded, when set, is told when the served certificate
	// expires, each time one is loaded.
	CertificateLoaded func(notAfter time.Time)
	Logf              func(format string, args ...any)
}

const (
	defaultMaxBodyBytes   = 2 << 20
	defaultMaxConcurrent  = 4
	defaultBusyWait       = 5 * time.Second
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
		ErrorLog:          log.New(serverLog{w}, "", 0),
	}
	scheme := "http"
	if w.CertFile != "" || w.KeyFile != "" {
		pair := &keyPair{certFile: w.CertFile, keyFile: w.KeyFile, logf: w.logf, loaded: w.CertificateLoaded}
		if _, err := pair.get(nil); err != nil {
			return fmt.Errorf("webhook: load TLS key pair: %w", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: pair.get}
		scheme = "https"
	}
	if w.ClientCAFile != "" {
		if srv.TLSConfig == nil {
			return errors.New("webhook: a client CA needs a TLS certificate")
		}
		// ServeTLS adds these to its own config, which a client's replaces.
		srv.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
		cas := &clientCAs{file: w.ClientCAFile, base: srv.TLSConfig, logf: w.logf}
		conf, err := cas.get(nil)
		if err != nil {
			return fmt.Errorf("webhook: load client CA: %w", err)
		}
		srv.TLSConfig = conf.Clone()
		srv.TLSConfig.GetConfigForClient = cas.get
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

// serverLog is the HTTP server's error log, the only place it reports a
// failed TLS handshake.
type serverLog struct{ w *Webhook }

func (l serverLog) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	// EOF: the peer closed the connection before sending a ClientHello.
	if strings.HasPrefix(msg, "http: TLS handshake error") && !strings.HasSuffix(msg, ": EOF") && l.w.HandshakeFailed != nil {
		l.w.HandshakeFailed()
	}
	l.w.logf("%s", msg)
	return len(p), nil
}

// keyPair is the certificate in certFile and keyFile, loaded again when
// either file is replaced or modified. The kubelet renews a mounted Secret
// by pointing it at new files.
type keyPair struct {
	certFile, keyFile string
	logf              func(format string, args ...any)
	// loaded, when set, is told when each certificate loaded expires.
	loaded func(notAfter time.Time)

	mu                sync.Mutex
	cert              *tls.Certificate
	certStat, keyStat os.FileInfo
}

// get serves each TLS handshake. A pair that fails to load after one has
// loaded, such as the two files caught mid-renewal, keeps the last good one
// served until the next handshake tries again.
func (k *keyPair) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	certStat, err := os.Stat(k.certFile)
	keyStat, keyErr := os.Stat(k.keyFile)
	if err == nil && keyErr == nil && k.cert != nil && unchanged(k.certStat, certStat) && unchanged(k.keyStat, keyStat) {
		return k.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		if k.cert == nil {
			return nil, err
		}
		k.logf("could not reload the TLS key pair, serving the previous one: %v", err)
		return k.cert, nil
	}
	k.cert, k.certStat, k.keyStat = &cert, certStat, keyStat
	if k.loaded != nil && cert.Leaf != nil {
		k.loaded(cert.Leaf.NotAfter)
	}
	return k.cert, nil
}

// clientCAs is base with the CAs in file, which a caller's certificate must
// chain to, loaded again when the file is replaced or modified.
type clientCAs struct {
	file string
	base *tls.Config
	logf func(format string, args ...any)

	mu   sync.Mutex
	conf *tls.Config
	stat os.FileInfo
}

// get serves each TLS handshake. A file that fails to load after one has
// loaded keeps the last good CAs until the next handshake tries again.
func (c *clientCAs) get(*tls.ClientHelloInfo) (*tls.Config, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stat, err := os.Stat(c.file)
	if err == nil && c.conf != nil && unchanged(c.stat, stat) {
		return c.conf, nil
	}
	pem, err := os.ReadFile(c.file)
	pool := x509.NewCertPool()
	if err == nil && !pool.AppendCertsFromPEM(pem) {
		err = fmt.Errorf("%s holds no PEM certificate", c.file)
	}
	if err != nil {
		if c.conf == nil {
			return nil, err
		}
		c.logf("could not reload the client CA, keeping the previous one: %v", err)
		return c.conf, nil
	}
	// A new config has new session ticket keys, so no session outlives its CA.
	c.conf, c.stat = c.base.Clone(), stat
	c.conf.ClientAuth, c.conf.ClientCAs = tls.RequireAndVerifyClientCert, pool
	return c.conf, nil
}

func unchanged(was, is os.FileInfo) bool {
	return os.SameFile(was, is) && was.ModTime().Equal(is.ModTime())
}

type webhookHandler struct {
	w    *Webhook
	emit func(*auditv1.Event, rbac.Cursor) error
	// mu makes checking, emitting and marking a batch's events atomic, so a
	// concurrent redelivery that finds them marked commits after they were
	// emitted.
	mu   sync.Mutex
	seen *recent
	// slots holds one token per batch being read and decoded.
	slots chan struct{}
	// rejected holds hashes of recently rejected bodies, so the sender's
	// retries of one bad batch are reported once.
	rejected *recent
}

func (w *Webhook) handler(emit func(*auditv1.Event, rbac.Cursor) error) http.Handler {
	capacity := w.DedupeCapacity
	if capacity <= 0 {
		capacity = defaultDedupeCapacity
	}
	slots := w.MaxConcurrent
	if slots <= 0 {
		slots = defaultMaxConcurrent
	}
	return &webhookHandler{w: w, emit: emit, seen: newRecent(capacity), rejected: newRecent(rejectedCapacity),
		slots: make(chan struct{}, slots)}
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
	if !h.acquire(r.Context()) {
		if h.w.Throttled != nil {
			h.w.Throttled()
		}
		rw.Header().Set("Retry-After", "1")
		return http.StatusTooManyRequests, errors.New("too many batches in progress")
	}
	if err := h.receive(rw, r); err != nil {
		return err.code, err.err
	}
	// The commit must finish even if the sender gives up waiting: its events
	// are emitted, and a redelivery is acknowledged only after they commit.
	if err := h.w.Commit(context.WithoutCancel(r.Context())); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("events not stored: %w", err)
	}
	return http.StatusOK, nil
}

func (h *webhookHandler) acquire(ctx context.Context) bool {
	wait := h.w.BusyWait
	if wait <= 0 {
		wait = defaultBusyWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case h.slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

type httpError struct {
	code int
	err  error
}

// receive reads, checks and emits one batch while holding a slot. It holds
// the body and at most one decoded event.
func (h *webhookHandler) receive(rw http.ResponseWriter, r *http.Request) *httpError {
	defer func() { <-h.slots }()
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
		return &httpError{http.StatusBadRequest, fmt.Errorf("read body: %w", err)}
	}
	if err := checkEventList(body); err != nil {
		return h.reject(http.StatusBadRequest, body, err)
	}
	if err := h.emitNew(body); err != nil {
		return &httpError{http.StatusInternalServerError, err}
	}
	return nil
}

func (h *webhookHandler) reject(code int, body []byte, err error) *httpError {
	sum := sha256.Sum256(body)
	key := strconv.Itoa(code) + "/" + string(sum[:])
	h.mu.Lock()
	retry := h.rejected.has(key)
	if !retry {
		h.rejected.add(key)
	}
	h.mu.Unlock()
	if !retry {
		if h.w.Rejected != nil {
			h.w.Rejected()
		}
		h.w.logf("rejected an audit batch with %d; the API server retries it, then drops it and its events: %v", code, err)
	}
	return &httpError{code, err}
}

// emitNew decodes a checked EventList one item at a time and emits the
// events that were not delivered before. An event is marked delivered only
// after it was emitted. An item that does not decode as an event is emitted
// as nil, so one bad event does not lose the batch.
func (h *webhookHandler) emitNew(body []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	cursor := rbac.Cursor{Source: h.w.ID()}
	dec := json.NewDecoder(bytes.NewReader(body))
	found, err := seekItems(dec)
	if err != nil {
		return err
	}
	redelivered := 0
	defer func() {
		if redelivered > 0 && h.w.Redelivered != nil {
			h.w.Redelivered(redelivered)
		}
	}()
	for found && dec.More() {
		ev := &auditv1.Event{}
		if err := dec.Decode(ev); err != nil {
			if errors.As(err, new(*json.SyntaxError)) {
				return fmt.Errorf("decode EventList: %w", err)
			}
			ev = nil
		}
		key := ""
		if id := requestID(ev); id != "" {
			key = id + "/" + string(ev.Stage)
			if h.seen.has(key) {
				redelivered++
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

// seekItems advances dec to the first element of the top-level items list.
// It reports false when the list is null, and an error when it is missing:
// the API server always sends it.
func seekItems(dec *json.Decoder) (bool, error) {
	if _, err := dec.Token(); err != nil {
		return false, fmt.Errorf("decode EventList: %w", err)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false, fmt.Errorf("decode EventList: %w", err)
		}
		if key != "items" {
			if err := dec.Decode(&skipped{}); err != nil {
				return false, fmt.Errorf("decode EventList: %w", err)
			}
			continue
		}
		switch tok, err := dec.Token(); {
		case err != nil:
			return false, fmt.Errorf("decode EventList: %w", err)
		case tok == nil:
			return false, nil
		case tok != json.Delim('['):
			return false, errors.New("decode EventList: items is not a list")
		}
		return true, nil
	}
	return false, errors.New(`decode EventList: no "items" list`)
}

// skipped consumes any JSON value without keeping it.
type skipped struct{}

func (*skipped) UnmarshalJSON([]byte) error { return nil }

// checkEventList checks that body is one audit.k8s.io/v1 EventList with an
// items list, without decoding its items, so a bad batch is rejected before
// any event is emitted.
func checkEventList(body []byte) error {
	var list struct {
		Kind       string    `json:"kind"`
		APIVersion string    `json:"apiVersion"`
		Items      []skipped `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return fmt.Errorf("decode EventList: %w", err)
	}
	if list.Kind != "EventList" || list.APIVersion != auditv1.SchemeGroupVersion.String() {
		return fmt.Errorf("want an %s EventList, got kind %q apiVersion %q", auditv1.SchemeGroupVersion, list.Kind, list.APIVersion)
	}
	// Unmarshal matches keys case-insensitively; emitNew reads only "items".
	_, err := seekItems(json.NewDecoder(bytes.NewReader(body)))
	return err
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

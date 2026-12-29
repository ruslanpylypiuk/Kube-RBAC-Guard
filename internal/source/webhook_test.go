package source

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func eventList(items ...string) []byte {
	return []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[` + strings.Join(items, ",") + `]}`)
}

func item(id, stage string) string {
	return fmt.Sprintf(`{"level":"Metadata","auditID":%q,"stage":%q,"verb":"get","requestURI":"/healthz","user":{"username":"u"}}`, id, stage)
}

type hookRecorder struct {
	mu      sync.Mutex
	events  []*auditv1.Event
	commits int
	// rejected counts the calls of Webhook.Rejected.
	rejected int
	codes    []int
}

func (r *hookRecorder) emit(ev *auditv1.Event, _ rbac.Cursor) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

func (r *hookRecorder) delivered() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, ev := range r.events {
		if ev == nil {
			out = append(out, "<malformed>")
		} else {
			out = append(out, string(ev.AuditID)+"/"+string(ev.Stage))
		}
	}
	return out
}

// serve runs w on a loopback port and returns its base URL.
func serve(t *testing.T, w *Webhook, rec *hookRecorder, scheme string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.Listener = ln
	if w.Commit == nil {
		w.Commit = func(context.Context) error {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.commits++
			return nil
		}
	}
	w.Rejected = func() { rec.mu.Lock(); rec.rejected++; rec.mu.Unlock() }
	w.Answered = func(code int) { rec.mu.Lock(); rec.codes = append(rec.codes, code); rec.mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, rbac.Cursor{}, rec.emit) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	return scheme + "://" + ln.Addr().String() + "/"
}

// post sends one request on its own connection, so no idle connection holds
// up the server's shutdown.
func post(t *testing.T, client *http.Client, url string, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestWebhookAcceptsAndDedupesRedeliveries(t *testing.T) {
	rec := &hookRecorder{}
	redelivered := 0
	url := serve(t, &Webhook{Redelivered: func(n int) { rec.mu.Lock(); redelivered += n; rec.mu.Unlock() }}, rec, "http")
	batch := eventList(item("a", "ResponseStarted"), item("b", "ResponseComplete"), item("a", "ResponseComplete"))
	for range 2 {
		if code := post(t, http.DefaultClient, url, batch); code != http.StatusOK {
			t.Fatalf("POST = %d", code)
		}
	}
	if code := post(t, http.DefaultClient, url, eventList(item("b", "ResponseComplete"), item("c", "ResponseComplete"))); code != http.StatusOK {
		t.Fatalf("POST = %d", code)
	}
	want := "a/ResponseStarted b/ResponseComplete a/ResponseComplete c/ResponseComplete"
	if got := strings.Join(rec.delivered(), " "); got != want {
		t.Fatalf("emitted %s, want %s", got, want)
	}
	if rec.commits != 3 || rec.rejected != 0 || redelivered != 4 {
		t.Fatalf("commits %d, rejected %d, redelivered %d", rec.commits, rec.rejected, redelivered)
	}
}

func TestWebhookRejectsBadRequests(t *testing.T) {
	rec := &hookRecorder{}
	url := serve(t, &Webhook{MaxBodyBytes: 512}, rec, "http")
	big := eventList(item("a", "ResponseComplete"), item("b", "ResponseComplete"), item("c", "ResponseComplete"),
		item("d", "ResponseComplete"), item("e", "ResponseComplete"))
	for _, tc := range []struct {
		name string
		body []byte
		want int
	}{
		{"over the cap", big, http.StatusRequestEntityTooLarge},
		{"not JSON", []byte(`{"kind":"EventList",`), http.StatusBadRequest},
		{"wrong kind", []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1"}`), http.StatusBadRequest},
		{"wrong version", []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1beta1","items":[]}`), http.StatusBadRequest},
		// The API server always sends "items", null for none; events under
		// another key would be acknowledged and lost.
		{"items under another key", []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","Items":[` + item("a", "ResponseComplete") + `]}`), http.StatusBadRequest},
		{"no items", []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1"}`), http.StatusBadRequest},
	} {
		if got := post(t, http.DefaultClient, url, tc.body); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Errorf("GET = %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	if len(rec.events) != 0 || rec.commits != 0 {
		t.Fatalf("rejected requests emitted %d events, %d commits", len(rec.events), rec.commits)
	}
	if rec.rejected != 6 || fmt.Sprint(rec.codes) != "[413 400 400 400 400 400 405]" {
		t.Fatalf("rejected %d, codes %v", rec.rejected, rec.codes)
	}
}

// One undecodable item is emitted as malformed; the rest of the batch counts.
func TestWebhookMalformedItemKeepsTheBatch(t *testing.T) {
	rec := &hookRecorder{}
	url := serve(t, &Webhook{}, rec, "http")
	if code := post(t, http.DefaultClient, url, eventList(item("a", "ResponseComplete"), `{"auditID":5}`, item("b", "ResponseComplete"))); code != http.StatusOK {
		t.Fatalf("POST = %d", code)
	}
	if got := strings.Join(rec.delivered(), " "); got != "a/ResponseComplete <malformed> b/ResponseComplete" {
		t.Fatalf("emitted %s", got)
	}
}

func TestWebhookFailedCommitIsNotAcknowledged(t *testing.T) {
	rec := &hookRecorder{}
	w := &Webhook{Commit: func(context.Context) error { return fmt.Errorf("disk full") }}
	url := serve(t, w, rec, "http")
	if code := post(t, http.DefaultClient, url, eventList(item("a", "ResponseComplete"))); code != http.StatusInternalServerError {
		t.Fatalf("POST = %d, want 500", code)
	}
}

func TestWebhookServesTLS(t *testing.T) {
	dir := t.TempDir()
	certPEM := writeSelfSigned(t, dir)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	rec := &hookRecorder{}
	url := serve(t, &Webhook{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}, rec, "https")
	if code := post(t, client, url, eventList(item("a", "ResponseComplete"))); code != http.StatusOK {
		t.Fatalf("POST over TLS = %d", code)
	}
	if code := post(t, http.DefaultClient, strings.Replace(url, "https", "http", 1), eventList()); code != http.StatusBadRequest || rec.commits != 1 || rec.rejected != 0 {
		t.Fatalf("plain HTTP on the TLS port = %d, commits %d, rejected %d", code, rec.commits, rec.rejected)
	}
}

// A caller that fails the TLS handshake, such as an API server whose webhook
// kubeconfig has the wrong CA, or one speaking plain HTTP, is counted; a
// connection closed before a handshake began, such as a TCP probe, is not.
// The served certificate's expiry is reported when it is loaded.
func TestWebhookReportsFailedHandshakesAndExpiry(t *testing.T) {
	dir := t.TempDir()
	certPEM := writeSelfSigned(t, dir)
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	failed := 0
	var expiry []time.Time
	w := &Webhook{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key"),
		HandshakeFailed:   func() { mu.Lock(); failed++; mu.Unlock() },
		CertificateLoaded: func(at time.Time) { mu.Lock(); expiry = append(expiry, at); mu.Unlock() }}
	url := serve(t, w, &hookRecorder{}, "https")
	addr := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	count := func() int { mu.Lock(); defer mu.Unlock(); return failed }

	probe, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	time.Sleep(100 * time.Millisecond)
	if conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}); err == nil {
		conn.Close()
		t.Fatal("a client without the CA completed the handshake")
	}
	if code := post(t, http.DefaultClient, strings.Replace(url, "https", "http", 1), eventList()); code != http.StatusBadRequest {
		t.Fatalf("plain HTTP on the TLS port = %d", code)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	if code := post(t, client, url, eventList(item("a", "ResponseComplete"))); code != http.StatusOK {
		t.Fatalf("POST with the CA = %d", code)
	}
	for deadline := time.Now().Add(5 * time.Second); count() < 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if failed != 2 {
		t.Errorf("%d failed handshakes counted, want 2 (wrong CA, plain HTTP)", failed)
	}
	if len(expiry) != 1 || !expiry[0].Equal(cert.NotAfter) {
		t.Errorf("expiry reported %v, want [%v]", expiry, cert.NotAfter)
	}
}

// A renewed certificate is served without a restart. The files are laid out
// as the kubelet mounts a Secret: it renews them by pointing ..data at a new
// directory.
func TestWebhookServesARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	renew := func(name string) *x509.CertPool {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(writeSelfSigned(t, filepath.Join(dir, name)))
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
		return pool
	}
	first := renew("..2026_12_19_10_00_00.1")
	for _, f := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", f), filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	url := serve(t, &Webhook{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}, &hookRecorder{}, "https")
	addr := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	handshake := func(roots *x509.CertPool) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err == nil {
			conn.Close()
		}
		return err
	}
	if err := handshake(first); err != nil {
		t.Fatalf("first certificate: %v", err)
	}
	if err := handshake(renew("..2026_12_19_11_00_00.2")); err != nil {
		t.Fatalf("after renewal: %v; the API server's deliveries fail once the old certificate expires", err)
	}
}

// With a client CA a caller without a certificate it signed posts nothing,
// and a CA that replaces it in the file takes over without a restart.
func TestWebhookAcceptsOnlyCallersOfItsClientCA(t *testing.T) {
	server, ours, other := t.TempDir(), newClientCA(t), newClientCA(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(writeSelfSigned(t, server))
	caFile := filepath.Join(server, "ca.crt")
	step := 0
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(caFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
		step++
		if err := os.Chtimes(caFile, time.Now(), time.Now().Add(time.Duration(step)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	write(ours.pem)
	var failed atomic.Int32
	rec := &hookRecorder{}
	url := serve(t, &Webhook{CertFile: filepath.Join(server, "tls.crt"), KeyFile: filepath.Join(server, "tls.key"), ClientCAFile: caFile,
		HandshakeFailed: func() { failed.Add(1) }}, rec, "https")
	caller := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs, MinVersion: tls.VersionTLS12}}}
	}
	n := 0
	check := func(when string, c *http.Client, accepted bool) {
		t.Helper()
		n++
		resp, err := c.Post(url, "application/json", bytes.NewReader(eventList(item(fmt.Sprint(n), "ResponseComplete"))))
		if err == nil {
			defer resp.Body.Close()
			if resp.ProtoMajor != 2 {
				t.Errorf("%s: served over %s, want HTTP/2 as without a client CA", when, resp.Proto)
			}
		}
		if ok := err == nil && resp.StatusCode == http.StatusOK; ok != accepted {
			t.Errorf("%s: accepted %v (%v), want %v", when, ok, err, accepted)
		}
	}
	mine, theirs := caller(ours.issue(t, x509.ExtKeyUsageClientAuth)), caller(other.issue(t, x509.ExtKeyUsageClientAuth))
	check("signed by the CA", mine, true)
	check("no certificate", caller(), false)
	check("signed by another CA", theirs, false)
	check("a server certificate of the CA", caller(ours.issue(t, x509.ExtKeyUsageServerAuth)), false)
	write([]byte("half-written\n"))
	check("while the file is broken", mine, true)
	check("no certificate, while the file is broken", caller(), false)
	write(slices.Concat(ours.pem, other.pem))
	check("the old CA while both are trusted", mine, true)
	check("the new CA while both are trusted", theirs, true)
	write(other.pem)
	check("the old CA once it is gone", mine, false)
	check("the new CA alone", theirs, true)
	if got := rec.delivered(); len(got) != 5 {
		t.Errorf("counted %v, want the five accepted batches", got)
	}
	for deadline := time.Now().Add(5 * time.Second); failed.Load() < 5 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if failed.Load() != 5 {
		t.Errorf("%d failed handshakes counted, want 5", failed.Load())
	}
}

type clientCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newClientCA(t *testing.T) clientCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return clientCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca clientCA) issue(t *testing.T, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kube-apiserver"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writeSelfSigned(t *testing.T, dir string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kuberbacguard-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPEM
}

func TestRecentForgetsOldestFirst(t *testing.T) {
	r := newRecent(2)
	r.add("a")
	r.add("b")
	r.add("c")
	if r.has("a") || !r.has("b") || !r.has("c") {
		t.Fatalf("after a, b, c with capacity 2: a=%v b=%v c=%v", r.has("a"), r.has("b"), r.has("c"))
	}
	r.add("d")
	if r.has("b") || !r.has("c") || !r.has("d") {
		t.Fatal("second eviction did not drop b")
	}
}

// A pair caught mid-renewal, a certificate that does not parse, keeps the
// last good one served, and the next good pair is served once it lands.
func TestWebhookKeepsTheLastGoodCertificate(t *testing.T) {
	dir := t.TempDir()
	first := x509.NewCertPool()
	first.AppendCertsFromPEM(writeSelfSigned(t, dir))
	var mu sync.Mutex
	var logged []string
	w := &Webhook{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key"),
		Logf: func(format string, args ...any) {
			mu.Lock()
			logged = append(logged, fmt.Sprintf(format, args...))
			mu.Unlock()
		}}
	addr := strings.TrimSuffix(strings.TrimPrefix(serve(t, w, &hookRecorder{}, "https"), "https://"), "/")
	handshake := func(roots *x509.CertPool) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err == nil {
			conn.Close()
		}
		return err
	}
	if err := handshake(first); err != nil {
		t.Fatalf("first certificate: %v", err)
	}
	// Each write moves the files' times on, so a filesystem with whole-second
	// times still shows them changed.
	touch := func(after time.Duration) {
		t.Helper()
		for _, f := range []string{w.CertFile, w.KeyFile} {
			if err := os.Chtimes(f, time.Now().Add(after), time.Now().Add(after)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(w.CertFile, []byte("half-written\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(time.Minute)
	if err := handshake(first); err != nil {
		t.Fatalf("with a broken certificate file: %v; the previous certificate must still be served", err)
	}
	mu.Lock()
	warned := slices.ContainsFunc(logged, func(s string) bool {
		return strings.HasPrefix(s, "could not reload the TLS key pair, serving the previous one")
	})
	mu.Unlock()
	if !warned {
		t.Errorf("no warning of the failed reload in %q", logged)
	}
	second := x509.NewCertPool()
	second.AppendCertsFromPEM(writeSelfSigned(t, dir))
	touch(2 * time.Minute)
	if err := handshake(second); err != nil {
		t.Fatalf("after the renewal landed: %v", err)
	}
}

// Run refuses to start without a commit, a loadable key pair or its port,
// rather than receive batches it cannot keep.
func TestWebhookRunRefusesWhatItCannotServe(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	commit := func(context.Context) error { return nil }
	dir := t.TempDir()
	for name, c := range map[string]struct {
		w    *Webhook
		want string
	}{
		"no commit":   {&Webhook{Listen: "127.0.0.1:0"}, "webhook: Commit is required"},
		"no key pair": {&Webhook{Listen: "127.0.0.1:0", Commit: commit, CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}, "webhook: load TLS key pair: open "},
		"port in use": {&Webhook{Listen: busy.Addr().String(), Commit: commit}, "address already in use"},
	} {
		// A Run that wrongly starts serving returns nil at the deadline.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := c.w.Run(ctx, rbac.Cursor{}, func(*auditv1.Event, rbac.Cursor) error { return nil })
		cancel()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The API server sends an empty batch with items null; it is acknowledged
// and adds nothing.
func TestWebhookAcknowledgesAnEmptyBatch(t *testing.T) {
	rec := &hookRecorder{}
	url := serve(t, &Webhook{}, rec, "http")
	for _, body := range []string{
		`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":null}`,
		`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[]}`,
	} {
		if code := post(t, http.DefaultClient, url, []byte(body)); code != http.StatusOK {
			t.Errorf("%s: %d", body, code)
		}
	}
	if len(rec.events) != 0 || rec.commits != 2 || rec.rejected != 0 {
		t.Errorf("events %d, commits %d, rejected %d", len(rec.events), rec.commits, rec.rejected)
	}
}

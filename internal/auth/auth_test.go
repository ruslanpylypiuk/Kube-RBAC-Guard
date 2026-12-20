package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var ok = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("app")) })

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestNoneRefusesNonLoopbackListen(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8080", "127.0.0.2:8080", "[::1]:8080", "localhost:8080"} {
		if _, err := NewNone(listen); err != nil {
			t.Errorf("NewNone(%q): %v", listen, err)
		}
	}
	for _, listen := range []string{":8080", "0.0.0.0:8080", "[::]:8080", "10.1.2.3:8080", "kbg.example:8080", "127.0.0.1"} {
		if _, err := NewNone(listen); err == nil {
			t.Errorf("NewNone(%q) accepted a non-loopback address", listen)
		}
	}
}

// DNS rebinding: a page on another site whose name resolves to 127.0.0.1
// reaches the listener with its own name as Host.
func TestNoneChecksHost(t *testing.T) {
	h := None{}.Handler(ok)
	for host, want := range map[string]int{
		"localhost:8080":           http.StatusOK,
		"LocalHost":                http.StatusOK,
		"127.0.0.1:8080":           http.StatusOK,
		"127.0.0.2":                http.StatusOK,
		"[::1]:8080":               http.StatusOK,
		"[::1]":                    http.StatusOK,
		"evil.example:8080":        http.StatusForbidden,
		"localhost.evil.example":   http.StatusForbidden,
		"127.0.0.1.nip.io:8080":    http.StatusForbidden,
		"[::ffff:10.0.0.1]:8080":   http.StatusForbidden,
		"":                         http.StatusForbidden,
		"kbg.kuberbacguard.svc:80": http.StatusForbidden,
	} {
		r := httptest.NewRequest("GET", "/api/v1/view", nil)
		r.Host = host
		if got := serve(h, r).Code; got != want {
			t.Errorf("Host %q: %d, want %d", host, got, want)
		}
	}
}

func TestProxyConfig(t *testing.T) {
	for name, c := range map[string]struct {
		header string
		cidrs  []string
	}{
		"empty header":   {"", []string{"127.0.0.1/32"}},
		"bad CIDR":       {"X-Forwarded-Email", []string{"127.0.0.1"}},
		"no trusted net": {"X-Forwarded-Email", []string{" "}},
	} {
		if _, err := NewProxy(c.header, c.cidrs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProxyTrustsHeaderOnlyFromTrustedSources(t *testing.T) {
	p, err := NewProxy("x-auth-request-email", []string{"127.0.0.0/8", "::1/128", "10.0.0.7/32"})
	if err != nil {
		t.Fatal(err)
	}
	h := p.Handler(ok)
	cases := []struct {
		name, remote, header string
		want                 int
	}{
		{"sidecar on loopback", "127.0.0.1:41000", "alice@example.com", http.StatusOK},
		{"IPv6 loopback", "[::1]:41000", "alice@example.com", http.StatusOK},
		{"IPv4-mapped loopback", "[::ffff:127.0.0.1]:41000", "alice@example.com", http.StatusOK},
		{"listed proxy address", "10.0.0.7:5000", "alice@example.com", http.StatusOK},
		{"forged header from a pod", "10.0.0.8:5000", "admin@example.com", http.StatusForbidden},
		{"untrusted without header", "192.0.2.1:5000", "", http.StatusForbidden},
		{"trusted without header", "127.0.0.1:41000", "", http.StatusUnauthorized},
		{"trusted with blank header", "127.0.0.1:41000", "  ", http.StatusUnauthorized},
		{"unparsable remote address", "pipe", "alice@example.com", http.StatusForbidden},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/api/v1/view", nil)
		r.RemoteAddr = c.remote
		if c.header != "" {
			r.Header.Set("X-Auth-Request-Email", c.header)
		}
		if got := serve(h, r).Code; got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	// Only the configured header counts.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-Email", "alice@example.com")
	if got := serve(h, r).Code; got != http.StatusUnauthorized {
		t.Errorf("default header with a custom one configured: %d, want 401", got)
	}
}

// Each mode passes on who signed in, which writes record.
func TestModesNameTheUser(t *testing.T) {
	who := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := User(r)
		_, _ = w.Write([]byte(u))
	})
	check := func(mode string, h http.Handler, r *http.Request, want string) {
		t.Helper()
		if w := serve(h, r); w.Code != http.StatusOK || w.Body.String() != want {
			t.Errorf("%s: %d %q, want %q", mode, w.Code, w.Body, want)
		}
	}
	r := httptest.NewRequest("POST", "/api/v1/exceptions", nil)
	r.Host = "localhost:8080"
	check("none", None{}.Handler(who), r, "local")

	b := newCountingBasic(t, "alice:"+bcryptHash(t, "pw"))
	check("basic", b.Handler(who), basicRequest("alice", "pw"), "alice")

	p, _ := NewProxy("X-Forwarded-Email", []string{"127.0.0.0/8"})
	r = httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-Email", " bob@example.com\x07 ")
	check("proxy, trimmed and without control characters", p.Handler(who), r, "bob@example.com")
	r.Header.Set("X-Forwarded-Email", strings.Repeat("é", maxUserLen+44))
	check("proxy, cut to the stored length in whole characters", p.Handler(who), r, strings.Repeat("é", maxUserLen))

	f := newOIDC(t, nil)
	h := f.o.Handler(who)
	for want, s := range map[string]session{
		"carol@example.com": {Subject: "u-3", Email: "carol@example.com"},
		"u-4":               {Subject: "u-4"},
	} {
		s.Expires = f.now.Add(time.Hour).Unix()
		v, err := f.o.sealer.seal(sessionCookie, s)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/api/v1/view", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: v})
		check("oidc", h, r, want)
	}
}

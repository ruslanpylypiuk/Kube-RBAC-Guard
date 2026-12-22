package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

const (
	clientID     = "kuberbacguard"
	clientSecret = "client-secret"
	external     = "https://rbac.example.com"
)

// fakeIssuer is an OpenID provider in the test process: discovery and keys
// from oidctest, and a token endpoint that checks the client, the redirect
// URI and the PKCE verifier before it signs an ID token.
type fakeIssuer struct {
	srv  *httptest.Server
	key  *ecdsa.PrivateKey
	down atomic.Bool
	// forger, when set, signs ID tokens in place of key, under its key ID.
	forger atomic.Pointer[ecdsa.PrivateKey]

	mu    sync.Mutex
	codes map[string]grant
}

type grant struct {
	challenge string
	claims    map[string]any
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{key: key, codes: map[string]grant{}}
	disc := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k1", Algorithm: oidc.ES256}},
		Algorithms: []string{oidc.ES256}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", f.token)
	mux.Handle("/", disc)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	disc.SetIssuer(f.srv.URL)
	return f
}

// authorize stands in for the user signing in at the issuer: it records a
// code for the login's PKCE challenge and returns it.
func (f *fakeIssuer) authorize(t *testing.T, authURL *url.URL, claims map[string]any) string {
	t.Helper()
	q := authURL.Query()
	code := rand.Text()
	c := map[string]any{"iss": f.srv.URL, "aud": clientID, "sub": "user-1", "nonce": q.Get("nonce"),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	f.mu.Lock()
	f.codes[code] = grant{challenge: q.Get("code_challenge"), claims: c}
	f.mu.Unlock()
	return code
}

func (f *fakeIssuer) token(w http.ResponseWriter, r *http.Request) {
	user, pass, _ := r.BasicAuth()
	if r.ParseForm() != nil || r.Form.Get("grant_type") != "authorization_code" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if user == "" {
		user, pass = r.Form.Get("client_id"), r.Form.Get("client_secret")
	}
	f.mu.Lock()
	g, ok := f.codes[r.Form.Get("code")]
	delete(f.codes, r.Form.Get("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	switch {
	case user != clientID || pass != clientSecret,
		!ok,
		r.Form.Get("redirect_uri") != external+"/auth/callback",
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	claims, _ := json.Marshal(g.claims)
	key := f.key
	if k := f.forger.Load(); k != nil {
		key = k
	}
	idToken := oidctest.SignIDToken(key, "k1", oidc.ES256, string(claims))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}

type oidcFixture struct {
	t      *testing.T
	issuer *fakeIssuer
	o      *OIDC
	h      http.Handler
	now    time.Time
}

func newOIDC(t *testing.T, edit func(*OIDCConfig)) *oidcFixture {
	t.Helper()
	f := &oidcFixture{t: t, issuer: newFakeIssuer(t), now: time.Now().Truncate(time.Second)}
	cfg := OIDCConfig{
		IssuerURL: f.issuer.srv.URL, ClientID: clientID, ClientSecret: clientSecret, ExternalURL: external,
		AllowedEmails: []string{"Alice@Example.com"}, SessionKey: make([]byte, 32), SessionTTL: 8 * time.Hour,
		Now: func() time.Time { return f.now }, Logf: t.Logf,
	}
	rand.Read(cfg.SessionKey)
	if edit != nil {
		edit(&cfg)
	}
	o, err := NewOIDC(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.o, f.h = o, o.Handler(ok)
	return f
}

func (f *oidcFixture) get(target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Host = "rbac.example.com"
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return serve(f.h, r)
}

func cookieFrom(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// start begins a sign-in and returns the issuer URL the browser is sent to
// and the login cookie.
func (f *oidcFixture) start(rd string) (*url.URL, *http.Cookie) {
	f.t.Helper()
	w := f.get("/auth/login?rd=" + url.QueryEscape(rd))
	if w.Code != http.StatusFound {
		f.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	c := cookieFrom(w, loginCookie)
	if c == nil {
		f.t.Fatal("login set no cookie")
	}
	return u, c
}

// signIn runs a whole sign-in with the given extra ID token claims and
// returns the callback's response.
func (f *oidcFixture) signIn(rd string, claims map[string]any) *httptest.ResponseRecorder {
	f.t.Helper()
	authURL, login := f.start(rd)
	code := f.issuer.authorize(f.t, authURL, claims)
	return f.get("/auth/callback?code="+code+"&state="+authURL.Query().Get("state"), login)
}

var alice = map[string]any{"email": "alice@example.com", "email_verified": true}

func TestOIDCSignIn(t *testing.T) {
	f := newOIDC(t, nil)
	if w := f.get("/api/v1/view"); w.Code != http.StatusUnauthorized {
		t.Fatalf("API without a session: %d", w.Code)
	}
	if w := f.get("/?x=1"); w.Code != http.StatusFound || w.Header().Get("Location") != "/auth/login?rd=%2F%3Fx%3D1" {
		t.Fatalf("page without a session: %d %q", w.Code, w.Header().Get("Location"))
	}

	authURL, login := f.start("/?focus=demo")
	q := authURL.Query()
	for k, want := range map[string]string{
		"client_id": clientID, "response_type": "code", "response_mode": "query", "code_challenge_method": "S256",
		"redirect_uri": external + "/auth/callback", "scope": "openid email profile",
	} {
		if q.Get(k) != want {
			t.Errorf("auth URL %s = %q, want %q", k, q.Get(k), want)
		}
	}
	if !strings.HasPrefix(authURL.String(), f.issuer.srv.URL+"/auth?") || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Errorf("auth URL %s", authURL)
	}
	if !login.HttpOnly || !login.Secure || login.SameSite != http.SameSiteLaxMode || login.Path != "/" || login.MaxAge != 600 {
		t.Errorf("login cookie %+v", login)
	}

	code := f.issuer.authorize(t, authURL, alice)
	w := f.get("/auth/callback?code="+code+"&state="+q.Get("state"), login)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/?focus=demo" {
		t.Fatalf("callback: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	s := cookieFrom(w, sessionCookie)
	if s == nil || !s.HttpOnly || !s.Secure || s.SameSite != http.SameSiteLaxMode || s.Path != "/" || s.MaxAge != 8*3600 {
		t.Fatalf("session cookie %+v", s)
	}
	if c := cookieFrom(w, loginCookie); c == nil || c.MaxAge >= 0 {
		t.Errorf("the login cookie was not cleared: %+v", c)
	}
	if w := f.get("/api/v1/view", s); w.Code != http.StatusOK || w.Body.String() != "app" {
		t.Fatalf("API with a session: %d", w.Code)
	}

	// The cookie holds subject, email and expiry only.
	var got session
	if err := f.o.sealer.open(sessionCookie, s.Value, &got); err != nil {
		t.Fatal(err)
	}
	if got != (session{Subject: "user-1", Email: "alice@example.com", Expires: f.now.Add(8 * time.Hour).Unix()}) {
		t.Errorf("session %+v", got)
	}

	// The login cookie is single-use: replaying the callback fails.
	if w := f.get("/auth/callback?code="+code+"&state="+q.Get("state"), login); w.Code == http.StatusFound {
		t.Error("a replayed callback signed in again")
	}
}

// The redirect URI comes from --external-url, never the Host header.
func TestOIDCRedirectURIIgnoresHost(t *testing.T) {
	f := newOIDC(t, nil)
	r := httptest.NewRequest("GET", "/auth/login", nil)
	r.Host = "evil.example"
	w := serve(f.h, r)
	u, _ := url.Parse(w.Header().Get("Location"))
	if got := u.Query().Get("redirect_uri"); got != external+"/auth/callback" {
		t.Fatalf("redirect_uri %q", got)
	}
}

func TestOIDCAllowLists(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*OIDCConfig)
		claims map[string]any
		want   int
	}{
		{"allowed email, verified", nil, alice, http.StatusFound},
		{"allowed email, verified as a string", nil, map[string]any{"email": "alice@example.com", "email_verified": "true"}, http.StatusFound},
		{"allowed email, not verified", nil, map[string]any{"email": "alice@example.com", "email_verified": false}, http.StatusForbidden},
		{"allowed email, no email_verified", nil, map[string]any{"email": "alice@example.com"}, http.StatusForbidden},
		{"other email", nil, map[string]any{"email": "mallory@example.com", "email_verified": true}, http.StatusForbidden},
		{"allowed group in a custom claim",
			func(c *OIDCConfig) {
				c.AllowedEmails, c.AllowedGroups, c.GroupsClaim = nil, []string{"platform"}, "roles"
			},
			map[string]any{"roles": []string{"dev", "platform"}}, http.StatusFound},
		{"allowed group as a single string",
			func(c *OIDCConfig) { c.AllowedEmails, c.AllowedGroups = nil, []string{"platform"} },
			map[string]any{"groups": "platform"}, http.StatusFound},
		{"group in the wrong claim",
			func(c *OIDCConfig) { c.AllowedEmails, c.AllowedGroups = nil, []string{"platform"} },
			map[string]any{"roles": []string{"platform"}}, http.StatusForbidden},
		{"group not listed",
			func(c *OIDCConfig) { c.AllowedEmails, c.AllowedGroups = nil, []string{"platform"} },
			map[string]any{"groups": []string{"dev"}}, http.StatusForbidden},
		{"allow any", func(c *OIDCConfig) { c.AllowedEmails, c.AllowAny = nil, true }, map[string]any{}, http.StatusFound},
	}
	for _, c := range cases {
		f := newOIDC(t, c.edit)
		w := f.signIn("/", c.claims)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.name, w.Code, c.want, strings.TrimSpace(w.Body.String()))
		}
		if s := cookieFrom(w, sessionCookie); (s != nil && s.Value != "") != (c.want == http.StatusFound) {
			t.Errorf("%s: session cookie %+v", c.name, s)
		}
	}
}

// Only a verified email names the user, and writes record that name: an
// account anyone can make may claim any address. Without one the user is
// the subject.
func TestOIDCUserIsAVerifiedEmailOrTheSubject(t *testing.T) {
	who := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { u, _ := User(r); _, _ = w.Write([]byte(u)) })
	allowAny := func(c *OIDCConfig) { c.AllowedEmails, c.AllowAny = nil, true }
	platform := func(c *OIDCConfig) { c.AllowedEmails, c.AllowedGroups = nil, []string{"platform"} }
	for _, c := range []struct {
		name   string
		edit   func(*OIDCConfig)
		claims map[string]any
		want   string
	}{
		{"allow any, not verified", allowAny, map[string]any{"email": "admin@corp.example", "email_verified": false}, "user-1"},
		{"allow any, no email_verified", allowAny, map[string]any{"email": "admin@corp.example"}, "user-1"},
		{"allow any, verified", allowAny, map[string]any{"email": "bob@corp.example", "email_verified": true}, "bob@corp.example"},
		{"group, not verified", platform, map[string]any{"email": "admin@corp.example", "email_verified": "false", "groups": "platform"}, "user-1"},
		{"group, verified", platform, map[string]any{"email": "bob@corp.example", "email_verified": "true", "groups": "platform"}, "bob@corp.example"},
		{"allowed email", nil, alice, "alice@example.com"},
	} {
		f := newOIDC(t, c.edit)
		f.h = f.o.Handler(who)
		s := cookieFrom(f.signIn("/", c.claims), sessionCookie)
		if s == nil {
			t.Fatalf("%s: no session", c.name)
		}
		if w := f.get("/api/v1/view", s); w.Code != http.StatusOK || w.Body.String() != c.want {
			t.Errorf("%s: %d, user %q, want %q", c.name, w.Code, w.Body, c.want)
		}
	}
}

func TestOIDCCallbackAttacks(t *testing.T) {
	f := newOIDC(t, nil)
	authURL, login := f.start("/")
	state := authURL.Query().Get("state")
	code := f.issuer.authorize(t, authURL, alice)

	tampered := *login
	b := []byte(tampered.Value)
	b[len(b)/2] ^= 1
	tampered.Value = string(b)

	// A sealed session is not a login state, though the key is the same.
	sess, _ := f.o.sealer.seal(sessionCookie, loginState{State: state, Expires: f.now.Add(time.Hour).Unix()})
	swapped := &http.Cookie{Name: loginCookie, Value: sess}

	cases := []struct {
		name   string
		target string
		cookie *http.Cookie
	}{
		{"missing state", "/auth/callback?code=" + code, login},
		{"wrong state", "/auth/callback?code=" + code + "&state=" + rand.Text(), login},
		{"missing code", "/auth/callback?state=" + state, login},
		{"no login cookie", "/auth/callback?code=" + code + "&state=" + state, nil},
		{"tampered login cookie", "/auth/callback?code=" + code + "&state=" + state, &tampered},
		{"session sealed as login", "/auth/callback?code=" + code + "&state=" + state, swapped},
	}
	for _, c := range cases {
		var w *httptest.ResponseRecorder
		if c.cookie != nil {
			w = f.get(c.target, c.cookie)
		} else {
			w = f.get(c.target)
		}
		if w.Code != http.StatusBadRequest || cookieFrom(w, sessionCookie) != nil {
			t.Errorf("%s: %d %v", c.name, w.Code, cookieFrom(w, sessionCookie))
		}
	}

	// An expired login, an error from the issuer, and a token for another
	// sign-in (wrong nonce) are refused too.
	f2 := newOIDC(t, nil)
	authURL, login = f2.start("/")
	code = f2.issuer.authorize(t, authURL, alice)
	f2.now = f2.now.Add(loginTTL + time.Second)
	if w := f2.get("/auth/callback?code="+code+"&state="+authURL.Query().Get("state"), login); w.Code != http.StatusBadRequest {
		t.Errorf("expired login: %d", w.Code)
	}
	authURL, login = f2.start("/")
	if w := f2.get("/auth/callback?error=access_denied&state="+authURL.Query().Get("state"), login); w.Code != http.StatusUnauthorized {
		t.Errorf("issuer error: %d", w.Code)
	}
	authURL, login = f2.start("/")
	code = f2.issuer.authorize(t, authURL, map[string]any{"email": "alice@example.com", "email_verified": true, "nonce": "other"})
	if w := f2.get("/auth/callback?code="+code+"&state="+authURL.Query().Get("state"), login); w.Code != http.StatusUnauthorized ||
		cookieFrom(w, sessionCookie) != nil {
		t.Errorf("wrong nonce: %d", w.Code)
	}
}

// The token's signature, issuer, audience and expiry are what make the
// sign-in the issuer's: a token failing any of them gets no session.
func TestOIDCRefusesTokensItCannotVerify(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		claims map[string]any
		forge  bool
	}{
		{name: "for another client", claims: map[string]any{"aud": "other-client"}},
		{name: "from another issuer", claims: map[string]any{"iss": "https://issuer.example.com"}},
		{name: "expired", claims: map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}},
		{name: "signed by another key", forge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOIDC(t, nil)
			if tc.forge {
				f.issuer.forger.Store(other)
			}
			claims := maps.Clone(alice)
			maps.Copy(claims, tc.claims)
			w := f.signIn("/", claims)
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "the ID token is not valid") || cookieFrom(w, sessionCookie) != nil {
				t.Fatalf("%d %q, session %v", w.Code, w.Body, cookieFrom(w, sessionCookie))
			}
		})
	}
}

func TestOIDCSessionCookie(t *testing.T) {
	f := newOIDC(t, nil)
	s := cookieFrom(f.signIn("/", alice), sessionCookie)
	if s == nil {
		t.Fatal("no session")
	}
	b := []byte(s.Value)
	b[len(b)-3] ^= 1
	tampered := &http.Cookie{Name: sessionCookie, Value: string(b)}
	if w := f.get("/api/v1/view", tampered); w.Code != http.StatusUnauthorized {
		t.Errorf("tampered session: %d", w.Code)
	}
	for _, v := range []string{"AA", "not base64!"} {
		if w := f.get("/api/v1/view", &http.Cookie{Name: sessionCookie, Value: v}); w.Code != http.StatusUnauthorized {
			t.Errorf("session %q: %d", v, w.Code)
		}
	}
	login, _ := f.o.sealer.seal(loginCookie, session{Subject: "x", Expires: f.now.Add(time.Hour).Unix()})
	if w := f.get("/api/v1/view", &http.Cookie{Name: sessionCookie, Value: login}); w.Code != http.StatusUnauthorized {
		t.Errorf("login state sealed as session: %d", w.Code)
	}
	f.now = f.now.Add(8*time.Hour - time.Second)
	if w := f.get("/api/v1/view", s); w.Code != http.StatusOK {
		t.Errorf("session before expiry: %d", w.Code)
	}
	f.now = f.now.Add(time.Second)
	if w := f.get("/api/v1/view", s); w.Code != http.StatusUnauthorized {
		t.Errorf("expired session: %d", w.Code)
	}

	// Groups never reach the cookie, so it stays far below 4 KB.
	f = newOIDC(t, func(c *OIDCConfig) { c.AllowedGroups = []string{"g-0"} })
	groups := make([]string, 400)
	for i := range groups {
		groups[i] = "g-" + strings.Repeat("x", 30) + string(rune('a'+i%26))
	}
	groups[0] = "g-0"
	s = cookieFrom(f.signIn("/", map[string]any{"email": strings.Repeat("a", 200) + "@example.com", "groups": groups}), sessionCookie)
	if s == nil || len(s.String()) > 1024 {
		t.Fatalf("session cookie is %d bytes", len(s.String()))
	}
}

func TestOIDCPostLoginRedirectIsLocal(t *testing.T) {
	for rd, want := range map[string]string{
		"/":                        "/",
		"/?focus=ns%2Fdemo":        "/?focus=ns%2Fdemo",
		"":                         "/",
		"//evil.example/":          "/",
		"/\\evil.example":          "/",
		"https://evil.example/":    "/",
		"javascript:alert(1)":      "/",
		"evil.example":             "/",
		"/\t/evil.example":         "/",
		"/%2F%2Fevil.example":      "/%2F%2Fevil.example",
		"/x\r\nSet-Cookie: a=b":    "/",
		"/@evil.example":           "/@evil.example",
		"///evil.example":          "/",
		"/ok/../..//evil.example/": "/evil.example/", // http.Redirect cleans the path
	} {
		f := newOIDC(t, nil)
		w := f.signIn(rd, alice)
		if w.Code != http.StatusFound || w.Header().Get("Location") != want {
			t.Errorf("rd %q: %d to %q, want %q", rd, w.Code, w.Header().Get("Location"), want)
		}
	}
}

func TestOIDCLogout(t *testing.T) {
	f := newOIDC(t, nil)
	s := cookieFrom(f.signIn("/", alice), sessionCookie)
	post := func(origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/auth/logout", nil)
		r.AddCookie(s)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return serve(f.h, r)
	}
	for _, origin := range []string{"", "https://evil.example", "http://rbac.example.com", "null"} {
		if w := post(origin); w.Code != http.StatusForbidden || cookieFrom(w, sessionCookie) != nil {
			t.Errorf("logout with Origin %q: %d", origin, w.Code)
		}
	}
	if w := f.get("/auth/logout", s); w.Code == http.StatusOK {
		t.Error("GET signed out")
	}
	w := post(external)
	if c := cookieFrom(w, sessionCookie); w.Code != http.StatusOK || c == nil || c.MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", w.Code, c)
	}
}

// The issuer is discovered at the first sign-in, not at start, and a failed
// discovery is retried.
func TestOIDCDiscoversLazily(t *testing.T) {
	f := newOIDC(t, nil)
	f.issuer.down.Store(true)
	if w := f.get("/auth/login"); w.Code != http.StatusBadGateway {
		t.Fatalf("login with the issuer down: %d", w.Code)
	}
	f.issuer.down.Store(false)
	if w := f.signIn("/", alice); w.Code != http.StatusFound {
		t.Fatalf("sign-in after the issuer came back: %d %s", w.Code, w.Body)
	}
}

func TestOIDCConfig(t *testing.T) {
	base := func() OIDCConfig {
		return OIDCConfig{IssuerURL: "https://dex.example.com", ClientID: clientID, ExternalURL: external,
			AllowedEmails: []string{"a@example.com"}, SessionKey: make([]byte, 32), SessionTTL: time.Hour}
	}
	if _, err := NewOIDC(base()); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	for name, edit := range map[string]func(*OIDCConfig){
		"no external URL":              func(c *OIDCConfig) { c.ExternalURL = "" },
		"http external URL":            func(c *OIDCConfig) { c.ExternalURL = "http://rbac.example.com" },
		"external URL with a path":     func(c *OIDCConfig) { c.ExternalURL = external + "/krg" },
		"external URL with a query":    func(c *OIDCConfig) { c.ExternalURL = external + "/?a=b" },
		"external URL without a host":  func(c *OIDCConfig) { c.ExternalURL = "https:///" },
		"no issuer":                    func(c *OIDCConfig) { c.IssuerURL = "" },
		"no client":                    func(c *OIDCConfig) { c.ClientID = "" },
		"no allow list":                func(c *OIDCConfig) { c.AllowedEmails = nil },
		"short session key":            func(c *OIDCConfig) { c.SessionKey = make([]byte, 16) },
		"no session TTL":               func(c *OIDCConfig) { c.SessionTTL = 0 },
		"external URL with a userinfo": func(c *OIDCConfig) { c.ExternalURL = "https://u@rbac.example.com" },
	} {
		c := base()
		edit(&c)
		if _, err := NewOIDC(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:8080/", "https://rbac.example.com/"} {
		c := base()
		c.ExternalURL = u
		if _, err := NewOIDC(c); err != nil {
			t.Errorf("external URL %q: %v", u, err)
		}
	}
}

// A browser drops a cookie over 4,096 bytes of name and value, so a sealed
// value either fits or is refused before it is set.
func TestOIDCSealedCookieFitsABrowser(t *testing.T) {
	const browserMax = 4096
	f := newOIDC(t, nil)
	for _, name := range []string{loginCookie, sessionCookie} {
		largest := strings.Repeat("x", 2998) // 3,000 bytes of JSON with its quotes
		v, err := f.o.sealer.seal(name, largest)
		if err != nil {
			t.Fatalf("%s: 3,000 bytes refused: %v", name, err)
		}
		if n := len(name) + len(v); n > browserMax {
			t.Errorf("%s: %d bytes of name and value, over %d", name, n, browserMax)
		}
		var got string
		if err := f.o.sealer.open(name, v, &got); err != nil || got != largest {
			t.Errorf("%s: the largest value does not open: %v", name, err)
		}
		if _, err := f.o.sealer.seal(name, largest+"x"); err == nil {
			t.Errorf("%s: 3,001 bytes sealed", name)
		}
	}

	long := "/?focus=" + strings.Repeat("a", 2500)
	if w := f.signIn(long, alice); w.Code != http.StatusFound || w.Header().Get("Location") != long {
		t.Errorf("sign-in from a long address: %d %.80q", w.Code, w.Header().Get("Location"))
	}
	w := f.get("/auth/login?rd=/" + strings.Repeat("a", browserMax))
	if w.Code != http.StatusInternalServerError || cookieFrom(w, loginCookie) != nil || !strings.Contains(w.Body.String(), "too large") {
		t.Errorf("sign-in from an address no cookie can hold: %d %.80q", w.Code, w.Body)
	}
}

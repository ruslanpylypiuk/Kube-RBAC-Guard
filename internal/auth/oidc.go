package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	loginCookie   = "__Host-krg_login"
	sessionCookie = "__Host-krg_session"
	loginTTL      = 10 * time.Minute
)

type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	// ExternalURL is the UI's public origin, such as https://rbac.example.com.
	// The redirect URI is built from it, never from the Host header.
	ExternalURL string
	// Scopes default to openid, email and profile.
	Scopes []string
	// A user is admitted whose verified email is in AllowedEmails, or who
	// has a group in AllowedGroups (claim GroupsClaim, default "groups").
	// Both empty admit nobody unless AllowAny.
	AllowedEmails []string
	AllowedGroups []string
	GroupsClaim   string
	AllowAny      bool
	// SessionKey seals the session and login cookies: 32 bytes.
	SessionKey []byte
	SessionTTL time.Duration
	// HTTPClient talks to the issuer. Default: 10s timeout.
	HTTPClient *http.Client
	Now        func() time.Time
	Logf       func(format string, args ...any)
}

// OIDC signs users in with the Authorization Code flow and PKCE. The
// login's state, nonce and verifier live in a sealed cookie for 10 minutes.
// The session is a sealed cookie with only the subject, email and expiry:
// who may sign in is decided at login, so groups never enlarge the cookie.
// Sessions are stateless, so a copied cookie stays valid until it expires,
// even after sign-out; SessionTTL bounds that.
type OIDC struct {
	cfg      OIDCConfig
	origin   string
	callback string
	sealer   *sealer

	mu       sync.Mutex
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Redirect string `json:"r"`
	Expires  int64  `json:"e"`
}

type session struct {
	Subject string `json:"sub"`
	Email   string `json:"email,omitempty"`
	Expires int64  `json:"exp"`
}

// NewOIDC validates the configuration. It does not contact the issuer: that
// happens at the first sign-in, so an unreachable issuer never stops the UI.
func NewOIDC(cfg OIDCConfig) (*OIDC, error) {
	switch {
	case cfg.IssuerURL == "":
		return nil, fmt.Errorf("--oidc-issuer-url is required with --auth oidc")
	case cfg.ClientID == "":
		return nil, fmt.Errorf("--oidc-client-id is required with --auth oidc")
	case cfg.ExternalURL == "":
		return nil, fmt.Errorf("--external-url is required with --auth oidc")
	case len(cfg.AllowedEmails) == 0 && len(cfg.AllowedGroups) == 0 && !cfg.AllowAny:
		return nil, fmt.Errorf("--auth oidc admits nobody: set --oidc-allowed-emails or --oidc-allowed-groups, or --oidc-allow-any to admit every user of the issuer")
	case cfg.SessionTTL <= 0:
		return nil, fmt.Errorf("--session-ttl must be positive")
	}
	u, err := url.Parse(cfg.ExternalURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("--external-url must be an origin such as https://rbac.example.com, not %q", cfg.ExternalURL)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("--external-url must use https (http only for localhost), not %q", cfg.ExternalURL)
	}
	s, err := newSealer(cfg.SessionKey)
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}
	if !slices.Contains(cfg.Scopes, oidc.ScopeOpenID) {
		cfg.Scopes = append([]string{oidc.ScopeOpenID}, cfg.Scopes...)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	return &OIDC{cfg: cfg, origin: origin, callback: origin + "/auth/callback", sealer: s}, nil
}

func (*OIDC) Name() string { return "oidc" }

func (o *OIDC) Handler(app http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", o.login)
	mux.HandleFunc("GET /auth/callback", o.finish)
	mux.HandleFunc("POST /auth/logout", o.logout)
	mux.HandleFunc("/auth/", http.NotFound)
	mux.Handle("/", o.guard(app))
	return mux
}

func (o *OIDC) guard(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, ok := o.session(r); ok {
			app.ServeHTTP(w, withUser(r, cmp.Or(s.Email, s.Subject)))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.Error(w, "unauthorized: sign in at /auth/login", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/auth/login?rd="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
	})
}

func (o *OIDC) session(r *http.Request) (session, bool) {
	var s session
	c, err := r.Cookie(sessionCookie)
	if err != nil || o.sealer.open(sessionCookie, c.Value, &s) != nil {
		return s, false
	}
	return s, o.cfg.Now().Unix() < s.Expires
}

// provider discovers the issuer once; a failure is retried at the next sign-in.
func (o *OIDC) provider(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.oauth != nil {
		return o.oauth, o.verifier, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, o.cfg.HTTPClient), o.cfg.IssuerURL)
	if err != nil {
		return nil, nil, err
	}
	o.verifier = p.Verifier(&oidc.Config{ClientID: o.cfg.ClientID, Now: o.cfg.Now})
	o.oauth = &oauth2.Config{ClientID: o.cfg.ClientID, ClientSecret: o.cfg.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: o.callback, Scopes: o.cfg.Scopes}
	return o.oauth, o.verifier, nil
}

func (o *OIDC) login(w http.ResponseWriter, r *http.Request) {
	oauth, _, err := o.provider(r.Context())
	if err != nil {
		o.cfg.Logf("oidc: discover %s: %v", o.cfg.IssuerURL, err)
		http.Error(w, "the identity provider cannot be reached; try again later", http.StatusBadGateway)
		return
	}
	ls := loginState{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(),
		Redirect: localRedirect(r.URL.Query().Get("rd")), Expires: o.cfg.Now().Add(loginTTL).Unix()}
	v, err := o.sealer.seal(loginCookie, ls)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, cookie(loginCookie, v, loginTTL))
	http.Redirect(w, r, oauth.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier),
		oauth2.SetAuthURLParam("response_mode", "query")), http.StatusFound)
}

func (o *OIDC) finish(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var ls loginState
	c, err := r.Cookie(loginCookie)
	if err != nil || o.sealer.open(loginCookie, c.Value, &ls) != nil || o.cfg.Now().Unix() >= ls.Expires {
		http.Error(w, "sign-in expired or was started in another browser; open the page again", http.StatusBadRequest)
		return
	}
	// The login cookie is single-use.
	http.SetCookie(w, cookie(loginCookie, "", -1))
	if e := q.Get("error"); e != "" {
		http.Error(w, "the identity provider refused the sign-in: "+e, http.StatusUnauthorized)
		return
	}
	state, code := q.Get("state"), q.Get("code")
	if state == "" || code == "" || subtle.ConstantTimeCompare([]byte(state), []byte(ls.State)) != 1 {
		http.Error(w, "sign-in state does not match; open the page again", http.StatusBadRequest)
		return
	}

	oauth, verifier, err := o.provider(r.Context())
	if err != nil {
		o.cfg.Logf("oidc: discover %s: %v", o.cfg.IssuerURL, err)
		http.Error(w, "the identity provider cannot be reached; try again later", http.StatusBadGateway)
		return
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, o.cfg.HTTPClient)
	tok, err := oauth.Exchange(ctx, code, oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		o.cfg.Logf("oidc: code exchange: %v", err)
		http.Error(w, "the identity provider did not accept the sign-in code", http.StatusBadGateway)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		http.Error(w, "the identity provider returned no ID token", http.StatusBadGateway)
		return
	}
	idt, err := verifier.Verify(ctx, raw)
	if err != nil {
		o.cfg.Logf("oidc: ID token: %v", err)
		http.Error(w, "the ID token is not valid", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(ls.Nonce)) != 1 {
		http.Error(w, "the ID token does not belong to this sign-in", http.StatusUnauthorized)
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		http.Error(w, "the ID token claims cannot be read", http.StatusUnauthorized)
		return
	}
	email, ok := o.allow(claims)
	if !ok {
		o.cfg.Logf("oidc: refused subject %q email %q: not in the allow lists", idt.Subject, email)
		http.Error(w, "forbidden: you are signed in but not allowed to see this page", http.StatusForbidden)
		return
	}
	sv, err := o.sealer.seal(sessionCookie, session{Subject: idt.Subject, Email: email, Expires: o.cfg.Now().Add(o.cfg.SessionTTL).Unix()})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, cookie(sessionCookie, sv, o.cfg.SessionTTL))
	http.Redirect(w, r, ls.Redirect, http.StatusFound)
}

// allow returns the verified email, else "", and whether the user may sign
// in. An unverified email never names the user: anyone may claim any address
// in an account they make themselves.
func (o *OIDC) allow(claims map[string]any) (string, bool) {
	email, _ := claims["email"].(string)
	if !verified(claims["email_verified"]) {
		email = ""
	}
	if o.cfg.AllowAny {
		return email, true
	}
	if email != "" &&
		slices.ContainsFunc(o.cfg.AllowedEmails, func(a string) bool { return strings.EqualFold(a, email) }) {
		return email, true
	}
	for _, g := range stringList(claims[o.cfg.GroupsClaim]) {
		if slices.Contains(o.cfg.AllowedGroups, g) {
			return email, true
		}
	}
	return email, false
}

// verified reads email_verified, which some issuers send as a string.
func verified(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

func stringList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

const signedOut = `<!doctype html>
<meta charset="utf-8">
<title>Signed out</title>
<p>Signed out. <a href="/">Sign in again</a></p>
`

// logout clears the session. The Origin check keeps another site from
// signing a user out; the sealed cookie itself stays valid until it expires.
func (o *OIDC) logout(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Origin"), o.origin) {
		http.Error(w, "forbidden: sign-out must come from this site", http.StatusForbidden)
		return
	}
	http.SetCookie(w, cookie(sessionCookie, "", -1))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, signedOut)
}

func cookie(name, value string, ttl time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1}
	if ttl > 0 {
		c.MaxAge = int(ttl / time.Second)
	}
	return c
}

// localRedirect returns rd when it is a path on this site, else "/". A
// scheme, a host, "//" or a backslash (which browsers read as "/") would let
// the redirect leave the site.
func localRedirect(rd string) string {
	if !strings.HasPrefix(rd, "/") || strings.HasPrefix(rd, "//") || strings.ContainsFunc(rd, func(c rune) bool {
		return c == '\\' || c < 0x20 || c == 0x7f
	}) {
		return "/"
	}
	u, err := url.Parse(rd)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return rd
}

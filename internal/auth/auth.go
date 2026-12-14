// Package auth guards the read-only UI with one of four modes: none (loopback
// only), basic (htpasswd with bcrypt), oidc (Authorization Code with PKCE and
// a sealed session cookie) and proxy (a user header set by a trusted proxy).
package auth

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Mode guards an application. Its handler serves the mode's own /auth/*
// routes and passes every other request to app only once it is authenticated.
type Mode interface {
	Name() string
	Handler(app http.Handler) http.Handler
}

// None admits every request that reaches a loopback listener under a loopback
// Host. kubectl port-forward reaches the pod's loopback, so Kubernetes RBAC on
// pods/portforward is the gate.
type None struct{}

// NewNone refuses a listen address that is not loopback.
func NewNone(listen string) (None, error) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return None{}, err
	}
	if !isLoopback(host) {
		return None{}, fmt.Errorf("--auth none needs a loopback --listen address such as 127.0.0.1:8080, not %q", listen)
	}
	return None{}, nil
}

func (None) Name() string { return "none" }

// Handler refuses a Host header that is not loopback: a page on another site
// whose name resolves to 127.0.0.1 (DNS rebinding) sends its own name.
func (None) Handler(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if !isLoopback(strings.Trim(host, "[]")) {
			http.Error(w, "forbidden: the Host header must be localhost or a loopback address", http.StatusForbidden)
			return
		}
		app.ServeHTTP(w, r)
	})
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

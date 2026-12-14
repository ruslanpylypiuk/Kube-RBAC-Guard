package auth

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// Proxy trusts a user header, but only on connections from trusted
// addresses: the authenticating proxy's. Anyone else could set the header.
type Proxy struct {
	header  string
	trusted []netip.Prefix
}

// NewProxy takes the header name and the CIDRs the proxy connects from.
func NewProxy(header string, cidrs []string) (*Proxy, error) {
	if strings.TrimSpace(header) == "" {
		return nil, fmt.Errorf("--proxy-user-header is empty")
	}
	p := &Proxy{header: http.CanonicalHeaderKey(strings.TrimSpace(header))}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("--proxy-trusted-cidrs: %v", err)
		}
		p.trusted = append(p.trusted, prefix.Masked())
	}
	if len(p.trusted) == 0 {
		return nil, fmt.Errorf("--proxy-trusted-cidrs is empty")
	}
	return p, nil
}

func (*Proxy) Name() string { return "proxy" }

func (p *Proxy) Handler(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.trustedSource(r.RemoteAddr) {
			http.Error(w, "forbidden: not from a trusted proxy", http.StatusForbidden)
			return
		}
		user := strings.TrimSpace(r.Header.Get(p.header))
		if user == "" {
			http.Error(w, "unauthorized: the proxy sent no "+p.header, http.StatusUnauthorized)
			return
		}
		app.ServeHTTP(w, withUser(r, user))
	})
}

func (p *Proxy) trustedSource(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, t := range p.trusted {
		if t.Contains(ip) {
			return true
		}
	}
	return false
}

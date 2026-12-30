package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// Webhook is how the API server delivers its log to a collector in webhook
// mode, as the flags of collect say.
type Webhook struct {
	Listen                          string
	CertFile, KeyFile, ClientCAFile string
	InsecureHTTP                    bool
}

// expiry is how long before a certificate ends it is worth a warning.
const expiry = 14 * 24 * time.Hour

// Check checks the files the webhook serves with, and that it listens.
func (h Webhook) Check(ctx context.Context, now time.Time) []Check {
	const certificate, webhook, callers = "certificate", "webhook", "callers"
	var checks []Check
	if h.InsecureHTTP {
		checks = append(checks, warn(certificate, "the webhook serves plain HTTP, so the audit log crosses the network unencrypted, and anyone who reaches it may send events",
			"Serve TLS: --tls-cert-file and --tls-key-file, in the chart webhook.tls.secretName."))
	} else {
		checks = append(checks, h.certificate(certificate, now))
		switch pool, err := h.clientCA(); {
		case err != nil:
			checks = append(checks, fail(callers, "--tls-client-ca-file cannot be used: "+err.Error(), "Give the CA that signed the client certificate of the API server, in PEM."))
		case pool == nil:
			checks = append(checks, warn(callers, "the webhook takes events from anyone who reaches it, and a forged one makes a permission look used",
				"Pass --tls-client-ca-file, in the chart webhook.tls.clientCASecret, and let the API server present a client certificate."))
		default:
			checks = append(checks, pass(callers, "only one with a certificate of --tls-client-ca-file may send events"))
		}
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", h.address())
	if err != nil {
		return append(checks, warn(webhook, "nothing listens on "+h.address()+" here", "Start collect, or run doctor where it runs: kubectl exec into the collector's pod."))
	}
	conn.Close()
	return append(checks, pass(webhook, "a collector listens on %s", h.address()))
}

func (h Webhook) address() string {
	host, port, err := net.SplitHostPort(h.Listen)
	if err != nil {
		return h.Listen
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func (h Webhook) certificate(name string, now time.Time) Check {
	const fix = "The API server refuses such a webhook. Issue a certificate for the address in its --audit-webhook-config-file."
	pair, err := tls.LoadX509KeyPair(h.CertFile, h.KeyFile)
	if err != nil {
		return fail(name, "--tls-cert-file and --tls-key-file cannot be used: "+err.Error(), fix)
	}
	leaf := pair.Leaf
	names := leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	found := fmt.Sprintf("for %s, valid until %s", strings.Join(names, ", "), report.Stamp(leaf.NotAfter))
	switch {
	case len(names) == 0:
		return fail(name, "it holds no DNS name and no IP address (subjectAltName)", fix)
	case now.Before(leaf.NotBefore), now.After(leaf.NotAfter):
		return fail(name, fmt.Sprintf("it is valid from %s to %s, and not now", report.Stamp(leaf.NotBefore), report.Stamp(leaf.NotAfter)), fix)
	case leaf.NotAfter.Sub(now) < expiry:
		return warn(name, found, "Renew it. The collector reads the files again without a restart.")
	}
	return pass(name, "%s", found)
}

// clientCA is nil when any caller may send events.
func (h Webhook) clientCA() (*x509.CertPool, error) {
	if h.ClientCAFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(h.ClientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", h.ClientCAFile)
	}
	return pool, nil
}

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const serveSnapshot = `kind: ClusterRole
metadata: {name: reader}
rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]
`

// syncBuffer is a log output the test reads while serve writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

var (
	servingUI     = regexp.MustCompile(`serving the UI on (\S+) \((.*?)\)`)
	servingHealth = regexp.MustCompile(`serving /healthz on (\S+)`)
)

// startServe runs serve with args and returns the UI's address, the health
// address if any, what it said it serves, and a stop that waits for serve to
// return.
func startServe(t *testing.T, args ...string) (ui, health, what string, stop func()) {
	t.Helper()
	return startServer(t, runServe, args...)
}

// startServer is startServe for a command that ends in serve.
func startServer(t *testing.T, run func(context.Context, []string) error, args ...string) (ui, health, what string, stop func()) {
	t.Helper()
	var logged syncBuffer
	log.SetOutput(&logged)
	ctx, cancel := context.WithCancel(context.Background())
	var serveErr error
	stopped := make(chan struct{})
	go func() { serveErr = run(ctx, args); close(stopped) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			<-stopped
			log.SetOutput(os.Stderr)
			if serveErr != nil {
				t.Errorf("serve: %v", serveErr)
			}
		})
	}
	t.Cleanup(stop)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		select {
		case <-stopped:
			t.Fatalf("serve returned %v before it served:\n%s", serveErr, logged.String())
		default:
		}
		if m := servingUI.FindStringSubmatch(logged.String()); m != nil {
			if h := servingHealth.FindStringSubmatch(logged.String()); h != nil {
				health = h[1]
			}
			return m[1], health, m[2], stop
		}
	}
	t.Fatalf("serve did not start:\n%s", logged.String())
	return "", "", "", nil
}

func get(t *testing.T, url string, edit func(*http.Request)) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	if edit != nil {
		edit(req)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// A malformed htpasswd line may hold a password or a hash anywhere, also
// where the user belongs, so the log names the line and quotes none of it.
func TestServeKeepsHtpasswdOutOfTheLog(t *testing.T) {
	raw, err := bcrypt.GenerateFromPassword([]byte("hunter2"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hash := string(raw)
	for name, line := range map[string]string{
		"password first":   "hunter2:alice",
		"hash first":       hash + ":alice",
		"password alone":   "hunter2",
		"plain password":   "alice:hunter2",
		"password as user": "hunter2:" + hash + "\nhunter2:" + hash,
		"truncated hash":   "hunter2:" + hash[:20],
	} {
		dir := t.TempDir()
		stdout, stderr, code := kbg(t, dir, "serve", "--auth", "basic", "--htpasswd-file", writeFile(t, "htpasswd", line+"\n"), "--db", filepath.Join(dir, "kbg.db"))
		if code != 1 || !strings.Contains(stderr, "serve: htpasswd line ") {
			t.Errorf("%s: exit %d, stderr %q, want the line named", name, code, stderr)
		}
		if out := stdout + stderr; strings.Contains(out, "hunter2") || strings.Contains(out, hash[7:20]) {
			t.Errorf("%s: the output holds the secret: %q", name, out)
		}
	}
}

// serve --auth basic lets in only the users of its htpasswd file, answers
// /healthz on its own port without sign-in, and stops serving when its
// context ends.
func TestServeWithBasicAuth(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	htpasswd := writeFile(t, "htpasswd", "# users\nalice:"+string(hash)+"\n")
	snapshot := writeFile(t, "snapshot.yaml", serveSnapshot)
	ui, health, what, stop := startServe(t, "--auth", "basic", "--htpasswd-file", htpasswd, "--snapshot-file", snapshot, "--read-only",
		"--listen", "127.0.0.1:0", "--health-listen", "127.0.0.1:0", "--db", filepath.Join(t.TempDir(), "kbg.db"))
	if what != "auth basic, read-only" {
		t.Errorf("serve says it serves with %q", what)
	}
	for _, c := range []struct {
		name string
		edit func(*http.Request)
		want int
	}{
		{"no credentials", nil, http.StatusUnauthorized},
		{"wrong password", func(r *http.Request) { r.SetBasicAuth("alice", "guess") }, http.StatusUnauthorized},
		{"unknown user", func(r *http.Request) { r.SetBasicAuth("mallory", "s3cret") }, http.StatusUnauthorized},
		{"alice", func(r *http.Request) { r.SetBasicAuth("alice", "s3cret") }, http.StatusOK},
	} {
		if code, _ := get(t, "http://"+ui+"/", c.edit); code != c.want {
			t.Errorf("%s: GET / = %d, want %d", c.name, code, c.want)
		}
	}
	if code, body := get(t, "http://"+health+"/healthz", nil); code != http.StatusOK || body != "ok\n" {
		t.Errorf("GET /healthz = %d %q", code, body)
	}
	stop()
	for _, addr := range []string{ui, health} {
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			t.Errorf("%s still accepts connections after serve returned", addr)
		}
	}
}

// serve --auth oidc reads its session key and client secret files and asks
// for sign-in before the API answers; it does not reach the issuer to start.
func TestServeWithOIDC(t *testing.T) {
	key := writeFile(t, "session.key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+"\n")
	secret := writeFile(t, "client.secret", "s3cret\n")
	ui, _, what, _ := startServe(t, "--auth", "oidc", "--session-key-file", key, "--oidc-client-secret-file", secret,
		"--oidc-issuer-url", "http://127.0.0.1:1", "--oidc-client-id", "kbg", "--external-url", "http://127.0.0.1:8080",
		"--oidc-allowed-emails", "alice@example.com", "--oidc-scopes", "email",
		"--snapshot-file", writeFile(t, "snapshot.yaml", serveSnapshot),
		"--listen", "127.0.0.1:0", "--health-listen", "", "--db", filepath.Join(t.TempDir(), "kbg.db"))
	if what != "auth oidc, exceptions writable" {
		t.Errorf("serve says it serves with %q", what)
	}
	if code, body := get(t, "http://"+ui+"/api/v1/view", nil); code != http.StatusUnauthorized || !strings.Contains(body, "sign in at /auth/login") {
		t.Errorf("GET /api/v1/view without a session = %d %q", code, body)
	}
	if code, _ := get(t, "http://"+ui+"/", nil); code != http.StatusFound {
		t.Errorf("GET / without a session = %d, want a redirect to sign in", code)
	}
}

// Flags that cannot serve as asked are refused before anything listens.
func TestServeRefusesFlagsItCannotServe(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	short := writeFile(t, "short.key", base64.StdEncoding.EncodeToString([]byte("sixteen bytes!!!")))
	good := writeFile(t, "good.key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	snapshot := writeFile(t, "snapshot.yaml", serveSnapshot)
	oidc := []string{"--auth", "oidc", "--oidc-issuer-url", "http://127.0.0.1:1", "--oidc-client-id", "kbg",
		"--external-url", "http://127.0.0.1:8080", "--oidc-allow-any"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--refresh", "0s"}, "serve: --refresh must be positive"},
		{[]string{"--max-rbac-age", "0s"}, "serve: --max-rbac-age must be positive"},
		{[]string{"--max-audit-lag", "-1s"}, "serve: --max-audit-lag must be positive"},
		{[]string{"--refresh", "20m"}, "serve: --refresh 20m0s is longer than --max-rbac-age 15m0s"},
		{[]string{"--clusters-in-memory", "2"}, "serve: --clusters-in-memory needs --all-clusters"},
		{[]string{"--all-clusters", "--clusters-in-memory", "0"}, "serve: --clusters-in-memory must be at least 1"},
		{[]string{"--all-clusters", "--kubeconfig", missing}, "serve: --kubeconfig does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--context", "kind"}, "serve: --context does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--snapshot-file", snapshot}, "serve: --snapshot-file does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--audit-policy-file", snapshot}, "serve: --audit-policy-file does not apply to --all-clusters: give each cluster's policy to its collector"},
		{[]string{"--all-clusters", "--cluster", "a"}, "serve: --cluster does not apply to --all-clusters"},
		{[]string{"--htpasswd-file", missing}, "serve: --htpasswd-file does not apply to --auth none"},
		{[]string{"--auth", "basic", "--session-ttl", "1h"}, "serve: --session-ttl does not apply to --auth basic"},
		{[]string{"--auth", "sso"}, "serve: --auth must be none, basic, oidc or proxy"},
		{[]string{"--listen", "0.0.0.0:8080"}, "--auth none needs a loopback --listen address"},
		{[]string{"--auth", "basic"}, "serve: --auth basic needs --htpasswd-file"},
		{[]string{"--auth", "basic", "--htpasswd-file", missing}, "no such file or directory"},
		{[]string{"--auth", "proxy", "--proxy-trusted-cidrs", "10.0.0.0/33"}, "serve: --proxy-trusted-cidrs"},
		{oidc, "serve: --auth oidc needs --session-key-file"},
		{append(oidc, "--session-key-file", missing), "no such file or directory"},
		{append(oidc, "--session-key-file", short), "must hold 32 random bytes, base64-encoded"},
		{append(oidc, "--session-key-file", writeFile(t, "text.key", "not base64!")), "must hold 32 random bytes, base64-encoded"},
		{append(oidc, "--session-key-file", good, "--oidc-client-secret-file", missing), "no such file or directory"},
		{append(slices.Clone(oidc[:len(oidc)-1]), "--session-key-file", good), "--auth oidc admits nobody"},
		{[]string{"--snapshot-file", snapshot, "--health-listen", "", "--listen", busy.Addr().String()}, "address already in use"},
		{[]string{"--snapshot-file", snapshot, "--health-listen", busy.Addr().String()}, "serve: health: listen tcp " + busy.Addr().String()},
	} {
		// A serve that wrongly starts returns nil at the deadline, on ports of
		// its own.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := runServe(ctx, slices.Concat([]string{"--listen", "127.0.0.1:0", "--health-listen", "", "--db", filepath.Join(dir, "kbg.db")}, c.args))
		cancel()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
}

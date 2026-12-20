package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// within answers the request, or fails the test when that takes longer
// than a second: a request must never wait for a refresh.
func within(t *testing.T, h http.Handler, target string, hdr ...string) (code int, body string, etag string) {
	t.Helper()
	type answer struct {
		code       int
		body, etag string
	}
	done := make(chan answer, 1)
	go func() {
		w := get(h, target, hdr...)
		done <- answer{w.Code, w.Body.String(), w.Header().Get("ETag")}
	}()
	select {
	case a := <-done:
		return a.code, a.body, a.etag
	case <-time.After(time.Second):
		t.Fatalf("%s waited for the refresh", target)
		return 0, "", ""
	}
}

func eventsIn(t *testing.T, body string) int64 {
	t.Helper()
	var v View
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v.Report.Window.EventsSeen
}

// eventually polls the view until cond holds, for at most two seconds.
func eventually(t *testing.T, h http.Handler, what string, cond func(View) bool) View {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var v View
		w := get(h, "/api/v1/view")
		if err := json.Unmarshal(w.Body.Bytes(), &v); err == nil && cond(v) {
			return v
		}
		if time.Now().After(deadline) {
			t.Fatalf("never %s: %d %s", what, w.Code, w.Body)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Once a view is cached, a request after its refresh is due is answered at
// once from the cache; one read runs in the background for all requests,
// and its view is served when it is done.
func TestExpiredViewIsServedWhileTheReadRuns(t *testing.T) {
	var fetches atomic.Int32
	release := make(chan struct{})
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) {
		if fetches.Add(1) == 1 {
			return inputsWith(3), nil
		}
		<-release
		return inputsWith(4), nil
	})
	h := s.Handler()
	if code, body, _ := within(t, h, "/api/v1/view"); code != http.StatusOK || eventsIn(t, body) != 3 {
		t.Fatalf("first view: %d %s", code, body)
	}
	c.add(5 * time.Minute)
	for _, preset := range []string{"", "?idle=3d", "", "?idle=7d", ""} {
		if code, body, _ := within(t, h, "/api/v1/view"+preset); code != http.StatusOK || eventsIn(t, body) != 3 {
			t.Fatalf("expired view%s: %d %s", preset, code, body)
		}
	}
	close(release)
	eventually(t, h, "served the new read", func(v View) bool { return v.Report.Window.EventsSeen == 4 })
	if n := fetches.Load(); n != 2 {
		t.Errorf("%d reads, want one in the background for every request after the expiry", n)
	}
}

// timeout is the error chain of an API server that does not answer.
func timeout() error {
	return fmt.Errorf("list roles: %w", &url.Error{Op: "Get", URL: "https://10.255.255.1:6443/apis/rbac.authorization.k8s.io/v1/roles?limit=500",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ETIMEDOUT)}})
}

// A refresh that fails, or hangs, after a good read keeps the good view:
// requests never wait for it, and the view says since when and why the
// cluster could not be read.
func TestFailedRefreshKeepsTheGoodView(t *testing.T) {
	db := collected(t)
	l := loader(t, db)
	var failing atomic.Bool
	release := make(chan struct{})
	snapshot := l.Snapshot
	l.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) {
		if failing.Load() {
			<-release
			return rbac.Snapshot{}, timeout()
		}
		return snapshot(ctx)
	}
	s, c := newServer(auth.None{}, nil)
	l.Now, s.Fetch = c.now, l.Fetch
	h := s.Handler()
	code, good, tag := within(t, h, "/api/v1/view")
	if code != http.StatusOK || eventsIn(t, good) != 2 {
		t.Fatalf("first view: %d %s", code, good)
	}

	failing.Store(true)
	c.add(5 * time.Minute)
	if code, body, etag := within(t, h, "/api/v1/view"); code != http.StatusOK || etag != tag {
		t.Fatalf("while the refresh hangs: %d, tag %s, want the good view %s: %s", code, etag, tag, body)
	}
	close(release)
	want := "Could not read the cluster's RBAC since Dec 14 09:05 UTC: the Kubernetes API did not answer in time. " +
		"This shows what was read at Dec 14 09:00 UTC, and the server tries again every 10s."
	v := eventually(t, h, "warned of the failed read", func(v View) bool { return len(v.Report.Warnings) > 0 })
	if v.Report.Warnings[0] != want || v.Report.Window.EventsSeen != 2 || len(v.Report.Subjects) == 0 {
		t.Fatalf("after a failed refresh: warnings %q, %d events, %d subjects", v.Report.Warnings, v.Report.Window.EventsSeen, len(v.Report.Subjects))
	}

	// The retries that fail the same way keep the view and its tag.
	_, _, warned := within(t, h, "/api/v1/view")
	c.add(retry)
	within(t, h, "/api/v1/view")
	time.Sleep(20 * time.Millisecond)
	if _, body, etag := within(t, h, "/api/v1/view"); etag != warned {
		t.Errorf("a retry that failed the same way changed the view: %s", body)
	}

	failing.Store(false)
	c.add(retry)
	within(t, h, "/api/v1/view")
	eventually(t, h, "dropped the warning", func(v View) bool { return len(v.Report.Warnings) == 0 && v.Report.Window.EventsSeen == 2 })
}

// Without a good view a failed read is answered in words, with the raw
// error as detail.
func TestReadFailureIsReadable(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"timeout":  {timeout(), "Could not read the cluster's RBAC: the Kubernetes API did not answer in time."},
		"deadline": {fmt.Errorf("list pods: %w", context.DeadlineExceeded), "Could not read the cluster's RBAC: the Kubernetes API did not answer in time."},
		"refused": {fmt.Errorf("list roles: %w", &url.Error{Op: "Get", URL: "https://127.0.0.1:6443/apis", Err: &net.OpError{Op: "dial", Net: "tcp",
			Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}), "Could not read the cluster's RBAC: the Kubernetes API refused the connection."},
		"forbidden": {fmt.Errorf("list roles: %w", apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "roles"}, "",
			errors.New(`User "kbg" cannot list resource "roles"`))),
			`Could not read the cluster's RBAC: the Kubernetes API refused access (roles.rbac.authorization.k8s.io is forbidden: User "kbg" cannot list resource "roles").`},
		"unauthorized": {fmt.Errorf("list roles: %w", apierrors.NewUnauthorized("Unauthorized")),
			"Could not read the cluster's RBAC: the Kubernetes API did not accept the credentials."},
		"no host": {fmt.Errorf("list roles: %w", &url.Error{Op: "Get", URL: "https://api.gone:6443/apis", Err: &net.OpError{Op: "dial", Net: "tcp",
			Err: &net.DNSError{Err: "no such host", Name: "api.gone", IsNotFound: true}}}), "Could not read the cluster's RBAC: the Kubernetes API's host api.gone was not found."},
		"file": {errors.New("rbac.yaml: no Role, ClusterRole, RoleBinding or ClusterRoleBinding"),
			"Could not read the cluster's RBAC: rbac.yaml: no Role, ClusterRole, RoleBinding or ClusterRoleBinding."},
	} {
		l := loader(t, collected(t))
		l.Snapshot = func(context.Context) (rbac.Snapshot, error) { return rbac.Snapshot{}, c.err }
		s, _ := newServer(auth.None{}, l.Fetch)
		w := get(s.Handler(), "/api/v1/view")
		var got map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if got["error"] != c.want || !strings.Contains(got["detail"], c.err.Error()) {
			t.Errorf("%s:\n error %q\n  want %q\ndetail %q", name, got["error"], c.want, got["detail"])
		}
	}
}

// A refresh that reads the same data keeps the view, its date and its
// entity tag, so a poll gets 304; changed data, or an exception that has
// lapsed since, gives a new one.
func TestUnchangedReadKeepsTheEntityTag(t *testing.T) {
	var events atomic.Int64
	events.Store(3)
	var c *clock
	lapses := t0.Add(8 * time.Minute)
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) {
		in := inputsWith(events.Load())
		in.At = c.now()
		in.Exceptions = []rbac.Exception{{ID: "E", Cluster: "kind", Target: rbac.Target{Subject: rbac.Subject{Kind: rbac.KindUser, Name: "u"},
			Scope: rbac.SubjectScope()}, Until: lapses}}
		return in, nil
	})
	h := s.Handler()
	poll := func(what string, tag string) (int, string, string) {
		t.Helper()
		var code int
		var body, etag string
		// the first request after the expiry starts the read; poll until it is in
		for range 200 {
			if code, body, etag = within(t, h, "/api/v1/view", "If-None-Match", tag); etag != "" && (code == http.StatusOK || code == http.StatusNotModified) {
				s.mu.Lock()
				fresh := s.Now().Before(s.cur.expires)
				s.mu.Unlock()
				if fresh {
					return code, body, etag
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s: no fresh view", what)
		return 0, "", ""
	}
	_, first, tag := within(t, h, "/api/v1/view")

	c.add(5 * time.Minute)
	if code, _, etag := poll("unchanged", tag); code != http.StatusNotModified || etag != tag {
		t.Fatalf("unchanged data: %d, tag %s, want 304 with %s", code, etag, tag)
	}
	if _, body, _ := within(t, h, "/api/v1/view"); body != first {
		t.Errorf("unchanged data changed the view:\n%s\n%s", first, body)
	}

	c.add(5 * time.Minute)
	code, _, lapsed := poll("lapsed", tag)
	if code != http.StatusOK || lapsed == tag {
		t.Fatalf("an exception that lapsed kept the view: %d %s", code, lapsed)
	}

	events.Store(4)
	c.add(5 * time.Minute)
	if code, body, etag := poll("changed", lapsed); code != http.StatusOK || etag == lapsed || eventsIn(t, body) != 4 {
		t.Fatalf("changed data: %d, tag %s", code, etag)
	}
}

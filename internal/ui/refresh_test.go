package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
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
	eventually(t, h, "dropped the warning", func(v View) bool {
		c.add(retry) // each time: the last failed read may still be under way, and then no new one starts
		return len(v.Report.Warnings) == 0 && v.Report.Window.EventsSeen == 2
	})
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
		// The first request after the expiry starts the read and is answered
		// from the old inputs; poll until the read is in, then ask once more.
		for range 200 {
			within(t, h, "/api/v1/view", "If-None-Match", tag)
			s.mu.Lock()
			fresh := s.Now().Before(s.cur.expires)
			s.mu.Unlock()
			if fresh {
				return within(t, h, "/api/v1/view", "If-None-Match", tag)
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

// refused is the error chain of an API server that is down.
func refused() error {
	return fmt.Errorf("list roles: %w", &url.Error{Op: "Get", URL: "https://127.0.0.1:6443/apis/rbac.authorization.k8s.io/v1/roles?limit=500",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}})
}

// rbacServer serves the collected database with the fixture's RBAC, read
// from an API that down takes away, with a limit of 15 minutes on its age.
type rbacServer struct {
	s     *Server
	h     http.Handler
	c     *clock
	down  atomic.Bool
	reads atomic.Int32 // reads of RBAC
}

func newRBACServer(t *testing.T) *rbacServer {
	t.Helper()
	db := collected(t)
	l := loader(t, db)
	r := &rbacServer{}
	snapshot := l.Snapshot
	l.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) {
		r.reads.Add(1)
		if r.down.Load() {
			return rbac.Snapshot{}, refused()
		}
		return snapshot(ctx)
	}
	r.s, r.c = newServer(auth.None{}, nil)
	r.s.MaxRBACAge = 15 * time.Minute
	r.s.Exceptions = &Exceptions{DB: db, Cluster: "kind"}
	l.Now, r.s.Fetch = r.c.now, l.Fetch
	r.h = r.s.Handler()
	return r
}

// view asks for the view once, and waits for any read the request started.
func (r *rbacServer) view(t *testing.T) (View, string) {
	t.Helper()
	w := get(r.h, "/api/v1/view")
	r.s.bg.Wait()
	var v View
	if w.Code != http.StatusOK {
		t.Fatalf("view: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v, w.Header().Get("ETag")
}

// excessVerdicts are the verdicts of demo/excess's rule, by verb, with the
// reason of each that has one.
func excessVerdicts(v View) map[string]string {
	out := map[string]string{}
	for _, s := range v.Report.Subjects {
		if s.Subject.Name == "excess" {
			for _, p := range s.Bindings[0].Rules[0].Permissions {
				out[p.Verb] = strings.TrimSuffix(p.Verdict.String()+" "+p.Reason, " ")
			}
		}
	}
	return out
}

// (a) A request 2h24m after the last one, with the API down, gets a view
// that proposes nothing, dated by the last good read, and the plan answers
// 409. An excepted permission stays Excepted. Trunk served Unused and a plan
// from the RBAC it read 2h24m before.
func TestStaleRBACWithTheAPIDownHoldsTheView(t *testing.T) {
	r := newRBACServer(t)
	if w := send(r.h, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusCreated {
		t.Fatalf("except: %d %s", w.Code, w.Body)
	}
	if v, _ := r.view(t); excessVerdicts(v)["list"] != "Unused" || excessVerdicts(v)["delete"] != "Excepted" || v.Held != nil {
		t.Fatalf("fresh view: %v, held %+v", excessVerdicts(v), v.Held)
	}
	r.down.Store(true)
	r.c.add(2*time.Hour + 24*time.Minute)

	why := "RBAC was last read at Dec 14 09:00 UTC, and reads have failed since: the grants may have changed"
	v, _ := r.view(t)
	got := excessVerdicts(v)
	if got["get"] != "Used" || got["list"] != "Unobservable "+why || got["delete"] != "Excepted" {
		t.Errorf("verdicts %q", got)
	}
	if v.Held == nil || !v.Held.RBACReadAt.Equal(t0) || !v.Held.WindowEnd.Equal(t0.Add(72*time.Hour)) || !slices.Equal(v.Held.Reasons, []string{why}) {
		t.Errorf("held %+v", v.Held)
	}
	if len(v.Report.Warnings) == 0 || v.Report.Warnings[0] != why || len(v.Report.RemovableBindings)+len(v.Report.Risks.Remove) > 0 {
		t.Errorf("warnings %q, removable %+v", v.Report.Warnings, v.Report.RemovableBindings)
	}
	w := get(r.h, planURL(excessSA.String(), ""))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), why) {
		t.Errorf("plan: %d %s", w.Code, w.Body)
	}
}

// (b) The same with the API up: the request waits for one read, and the
// view is not held.
func TestStaleRBACWithTheAPIUpIsReadAgain(t *testing.T) {
	r := newRBACServer(t)
	r.view(t)
	r.c.add(2*time.Hour + 24*time.Minute)
	n := r.reads.Load()
	w := get(r.h, "/api/v1/view")
	if reads := r.reads.Load() - n; reads != 1 {
		t.Errorf("%d reads before the answer, want 1", reads)
	}
	var v View
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Held != nil || excessVerdicts(v)["list"] != "Unused" {
		t.Errorf("view after the read: %v, held %+v", excessVerdicts(v), v.Held)
	}
	if w := get(r.h, planURL(excessSA.String(), "")); w.Code != http.StatusOK {
		t.Errorf("plan: %d %s", w.Code, w.Body)
	}
}

// (c) Reads that succeed and find nothing changed keep the view and its
// entity tag for an hour and longer: the age counts from the last good
// read, not from the date of the inputs, which stays.
func TestUnchangedReadsNeverHold(t *testing.T) {
	r := newRBACServer(t)
	_, tag := r.view(t)
	for i := range 12 {
		r.c.add(5 * time.Minute)
		r.view(t)
		v, etag := r.view(t)
		if v.Held != nil || etag != tag {
			t.Fatalf("%dm: held %+v, tag %s, want %s", 5*(i+1), v.Held, etag, tag)
		}
	}
}

// (d) A good read at 09:58 and failed reads from 10:00: the view is held
// from 10:13, and the reason names 09:58.
func TestHeldFromTheLimitAfterTheLastGoodRead(t *testing.T) {
	r := newRBACServer(t)
	r.c.add(58 * time.Minute)
	r.view(t)
	r.c.add(2 * time.Minute)
	r.down.Store(true)
	for m := 10*60 + 0; m <= 10*60+13; m++ {
		v, _ := r.view(t)
		at := fmt.Sprintf("%02d:%02d", m/60, m%60)
		if held := v.Held != nil; held != (m >= 10*60+13) {
			t.Fatalf("%s: held %+v", at, v.Held)
		}
		if v.Held != nil && !strings.HasPrefix(v.Held.Reasons[0], "RBAC was last read at Dec 14 09:58 UTC,") {
			t.Fatalf("%s: reasons %q", at, v.Held.Reasons)
		}
		r.c.add(time.Minute)
	}
}

// (e) A view that is not held has the bytes it had before views could be:
// the hash of its JSON, without the field and the confidence lines added and
// changed since, is still the one that was its entity tag then.
func TestViewThatIsNotHeldIsUnchanged(t *testing.T) {
	const before = `"1bc0532967617cc20e9c0b1d"`
	r := newRBACServer(t)
	body := get(r.h, "/api/v1/view").Body.Bytes()
	then := bytes.Replace(body, []byte(`"defaultIdle":"",`), nil, 1)
	then = regexp.MustCompile(`"A grant whose role or binding last changed inside the window[^"]*",`).ReplaceAll(then, nil)
	then = regexp.MustCompile(`,"seen":\{.*?\}\}`).ReplaceAll(then, nil)
	then = regexp.MustCompile(` Give the policy to collect with [^"]*`).ReplaceAll(then, nil)
	then = bytes.Replace(then, []byte(" or from a workload that did not run"), nil, 1)
	then = bytes.Replace(then, []byte("such as by a disaster"), []byte("such as by a monthly CronJob or a disaster"), 1)
	if tag := etag(then); tag != before {
		t.Errorf("hash %s, want %s: %s", tag, before, body)
	}
}

// (g) RBAC read from a file has no age: the server is given no limit, and
// a failed read never holds the view.
func TestNoLimitNeverHolds(t *testing.T) {
	r := newRBACServer(t)
	r.s.MaxRBACAge = 0
	r.view(t)
	r.down.Store(true)
	r.c.add(2*time.Hour + 24*time.Minute)
	if v, _ := r.view(t); v.Held != nil || excessVerdicts(v)["list"] != "Unused" {
		t.Errorf("held %+v, verdicts %v", v.Held, excessVerdicts(v))
	}
}

// A log that ends more than --max-audit-lag before RBAC was read holds the
// view with the API up: an excepted permission stays Excepted, the plan
// answers 409, and the held view is cached until the next read.
func TestLaggingLogHoldsTheView(t *testing.T) {
	r := newRBACServer(t)
	r.s.MaxAuditLag = 15 * time.Minute
	if w := send(r.h, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusCreated {
		t.Fatalf("except: %d %s", w.Code, w.Body)
	}
	// the window ends at Dec 17 09:00: read 10 minutes after it, the log is within the limit
	r.c.add(72*time.Hour + 10*time.Minute)
	if v, _ := r.view(t); v.Held != nil || excessVerdicts(v)["list"] != "Unused" {
		t.Fatalf("10m after the end: held %+v, verdicts %v", v.Held, excessVerdicts(v))
	}
	r.c.add(6 * time.Minute)
	r.view(t) // its read ran behind the answer
	why := "The audit log ends at Dec 17 09:00 UTC, 16m before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag 1h to accept that"
	v, tag := r.view(t)
	got := excessVerdicts(v)
	if got["get"] != "Used" || got["list"] != "Unobservable "+why || got["delete"] != "Excepted" {
		t.Errorf("verdicts %q", got)
	}
	if v.Held == nil || !slices.Equal(v.Held.Reasons, []string{why}) || len(v.Report.Warnings) == 0 || v.Report.Warnings[0] != why {
		t.Errorf("held %+v, warnings %q", v.Held, v.Report.Warnings)
	}
	if w := get(r.h, planURL(excessSA.String(), "")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), why) {
		t.Errorf("plan: %d %s", w.Code, w.Body)
	}
	n := r.reads.Load()
	r.c.add(time.Minute)
	if _, again := r.view(t); again != tag || r.reads.Load() != n {
		t.Errorf("a minute later: tag %s, was %s, %d reads", again, tag, r.reads.Load()-n)
	}
}

// Perf: 100 requests in a minute at a refresh of 5 minutes read RBAC once.
func TestRBACReadsPerMinute(t *testing.T) {
	r := newRBACServer(t)
	for range 100 {
		get(r.h, "/api/v1/view")
		r.c.add(600 * time.Millisecond)
	}
	r.s.bg.Wait()
	if n := r.reads.Load(); n != 1 {
		t.Errorf("%d reads of RBAC, want 1", n)
	}
}

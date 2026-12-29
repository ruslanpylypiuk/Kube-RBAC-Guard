package ui

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

const origin = "http://localhost:8080"

func send(h http.Handler, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "localhost:8080"
	r.Header.Set("Origin", origin)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			r.Header.Del(hdr[i])
		} else {
			r.Header.Set(hdr[i], hdr[i+1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const (
	deletePods = `{"subject":{"kind":"ServiceAccount","namespace":"demo","name":"excess"},
		"binding":{"kind":"RoleBinding","namespace":"demo","name":"excess"},"role":{"kind":"Role","namespace":"demo","name":"excess"},
		"scope":{"kind":"permission","ruleIndex":0,"verb":"delete","apiGroup":"","resource":"pods"},"duration":"7d","reason":" monthly backup "}`
	allExcess  = `{"subject":{"kind":"ServiceAccount","namespace":"demo","name":"excess"},"scope":{"kind":"subject"},"duration":"30d"}`
	dnsBinding = `{"subject":{"kind":"ServiceAccount","namespace":"kube-system","name":"coredns"},
		"binding":{"kind":"ClusterRoleBinding","name":"dns"},"role":{"kind":"ClusterRole","name":"dns"},
		"scope":{"kind":"binding"},"duration":"never"}`
)

// collected writes a database with demo/excess's get on pods, an hour long.
func collected(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	// 3 days: long enough for the shortest idle preset to call a permission unused
	if err := st.Flush(context.Background(), []rbac.Usage{use(excess, "get", "pods", "demo")},
		rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(72 * time.Hour), EventsSeen: 2, EventsCounted: 2}), rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	return path
}

func exceptionServer(t *testing.T, mode auth.Mode, db string) (*Server, *clock, *atomic.Int32) {
	t.Helper()
	l := loader(t, db)
	s, c := newServer(mode, nil)
	var loads atomic.Int32
	l.Now = c.now
	s.Fetch = func(ctx context.Context) (Inputs, error) { loads.Add(1); return l.Fetch(ctx) }
	s.Exceptions = &Exceptions{DB: db, Cluster: "kind"}
	return s, c, &loads
}

type viewFacts struct {
	excess     map[string]rbac.Verdict
	narrowed   string
	removable  []string
	exceptions []rbac.Exception
}

func facts(t *testing.T, h http.Handler) viewFacts {
	t.Helper()
	w := get(h, "/api/v1/view")
	if w.Code != http.StatusOK {
		t.Fatalf("view: %d %s", w.Code, w.Body)
	}
	var v View
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	f := viewFacts{excess: map[string]rbac.Verdict{}, exceptions: v.Report.Exceptions}
	for _, s := range v.Report.Subjects {
		if s.Subject.Name != "excess" {
			continue
		}
		rule := s.Bindings[0].Rules[0]
		for _, p := range rule.Permissions {
			f.excess[p.Verb] = p.Verdict
		}
		if sg := rule.Suggestion; sg != nil {
			f.narrowed = sg.Action.String() + " " + strings.Join(sg.Rules[0].Verbs, ",")
		}
	}
	for _, rm := range v.Report.RemovableBindings {
		f.removable = append(f.removable, rm.Binding.Name)
	}
	return f
}

// The whole flow through the API: an exception turns a never-used
// permission Excepted at once, keeps it in the narrowed rule, keeps an
// excepted binding off the removable list, lapses after its week, and
// removing it restores the warning.
func TestExceptionsThroughTheAPI(t *testing.T) {
	db := collected(t)
	s, c, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()

	before := facts(t, h)
	if before.excess["get"] != rbac.Used || before.excess["delete"] != rbac.Unused || before.narrowed != "NarrowRule get" ||
		strings.Join(before.removable, ",") != "dns" {
		t.Fatalf("before: %+v", before)
	}

	w := send(h, "POST", "/api/v1/exceptions", deletePods)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var week rbac.Exception
	if err := json.Unmarshal(w.Body.Bytes(), &week); err != nil {
		t.Fatal(err)
	}
	if week.CreatedBy != "local" || week.Reason != "monthly backup" || !week.CreatedAt.Equal(t0) ||
		!week.Until.Equal(t0.Add(7*24*time.Hour)) || week.ID == "" || week.Cluster != "kind" {
		t.Fatalf("created %+v", week)
	}
	if w := send(h, "POST", "/api/v1/exceptions", dnsBinding); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}

	// No refresh has passed: the write itself made the cached view stale.
	after := facts(t, h)
	if after.excess["get"] != rbac.Used || after.excess["delete"] != rbac.Excepted || after.excess["list"] != rbac.Unused {
		t.Fatalf("after: %v", after.excess)
	}
	if after.narrowed != "NarrowRule delete,get" || len(after.removable) != 0 || len(after.exceptions) != 2 {
		t.Fatalf("after: narrowed %q, removable %v, %d exceptions", after.narrowed, after.removable, len(after.exceptions))
	}
	if got := listed(t, h); len(got) != 2 || (got[0].ID != week.ID && got[1].ID != week.ID) {
		t.Fatalf("listed %+v", got)
	}

	// A week later the 7d exception has lapsed; the other never does.
	refreshed(s, h, c, 7*24*time.Hour)
	lapsed := facts(t, h)
	if lapsed.excess["delete"] != rbac.Unused || len(lapsed.removable) != 0 || len(lapsed.exceptions) != 1 || len(listed(t, h)) != 1 {
		t.Fatalf("after a week: %+v", lapsed)
	}

	dns := listed(t, h)[0].ID
	if w := send(h, "DELETE", "/api/v1/exceptions/"+dns, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if got := facts(t, h); strings.Join(got.removable, ",") != "dns" || len(got.exceptions) != 0 {
		t.Fatalf("after removing: %+v", got)
	}
	for _, id := range []string{dns, "NOSUCH", "lower", strings.Repeat("A", 65)} {
		if w := send(h, "DELETE", "/api/v1/exceptions/"+id, ""); w.Code != http.StatusNotFound {
			t.Errorf("delete %s: %d", id, w.Code)
		}
	}
}

// An exception for all findings of an identity keeps every never-used
// permission of it, through every binding, and lists with no binding.
func TestSubjectExceptionThroughTheAPI(t *testing.T) {
	db := collected(t)
	s, _, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	w := send(h, "POST", "/api/v1/exceptions", allExcess)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `"binding"`) || !strings.Contains(w.Body.String(), `"scope":{"kind":"subject"}`) {
		t.Errorf("created %s", w.Body)
	}
	got := facts(t, h)
	if got.excess["get"] != rbac.Used || got.excess["list"] != rbac.Excepted || got.excess["delete"] != rbac.Excepted || got.narrowed != "" {
		t.Errorf("after: %v, narrowed %q", got.excess, got.narrowed)
	}
	if l := listed(t, h); len(l) != 1 || !l[0].Scope.IsSubject() || l[0].Binding != (rbac.ObjectRef{}) {
		t.Errorf("listed %+v", l)
	}
}

// Writes need a signed-in user, this site's Origin, JSON, a known duration
// and a target a grant could have; read-only mode refuses them all.
func TestExceptionWritesAreGuarded(t *testing.T) {
	db := collected(t)
	s, _, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	for name, c := range map[string]struct {
		body string
		hdr  []string
		want int
	}{
		"no Origin":             {deletePods, []string{"Origin", ""}, http.StatusForbidden},
		"another site":          {deletePods, []string{"Origin", "http://evil.example"}, http.StatusForbidden},
		"another port":          {deletePods, []string{"Origin", "http://localhost:9999"}, http.StatusForbidden},
		"opaque origin":         {deletePods, []string{"Origin", "null"}, http.StatusForbidden},
		"form post":             {deletePods, []string{"Content-Type", "text/plain"}, http.StatusUnsupportedMediaType},
		"unknown duration":      {strings.Replace(deletePods, `"7d"`, `"1y"`, 1), nil, http.StatusBadRequest},
		"no duration":           {strings.Replace(deletePods, `"duration":"7d",`, ``, 1), nil, http.StatusBadRequest},
		"scope of another kind": {strings.Replace(deletePods, `"kind":"permission"`, `"kind":"rule"`, 1), nil, http.StatusBadRequest},
		"role outside its ns":   {strings.Replace(deletePods, `"namespace":"demo","name":"excess"}`+",\n\t\t\"scope\"", `"namespace":"x","name":"excess"}`+",\n\t\t\"scope\"", 1), nil, http.StatusBadRequest},
		"unknown field":         {strings.Replace(deletePods, `"duration"`, `"admin":true,"duration"`, 1), nil, http.StatusBadRequest},
		"subject with binding":  {strings.Replace(deletePods, `{"kind":"permission","ruleIndex":0,"verb":"delete","apiGroup":"","resource":"pods"}`, `{"kind":"subject"}`, 1), nil, http.StatusBadRequest},
		"subject scope, no sa":  {strings.Replace(allExcess, `"name":"excess"`, `"name":""`, 1), nil, http.StatusBadRequest},
		"long reason":           {strings.Replace(deletePods, ` monthly backup `, strings.Repeat("x", 201), 1), nil, http.StatusBadRequest},
		"two objects":           {deletePods + deletePods, nil, http.StatusBadRequest},
		"too big":               {strings.Replace(deletePods, ` monthly backup `, strings.Repeat(" ", 9000), 1), nil, http.StatusRequestEntityTooLarge},
	} {
		if w := send(h, "POST", "/api/v1/exceptions", c.body, c.hdr...); w.Code != c.want || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, c.want)
		}
	}
	if w := send(h, "DELETE", "/api/v1/exceptions/ABC", "", "Origin", "http://evil.example"); w.Code != http.StatusForbidden {
		t.Errorf("cross-site delete: %d", w.Code)
	}
	if got := listed(t, h); len(got) != 0 {
		t.Fatalf("refused writes stored %+v", got)
	}

	// Basic: no credentials, no write; the user is recorded.
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	basic, _ := auth.NewBasic([]byte("alice:" + string(hash)))
	sb, _, _ := exceptionServer(t, basic, db)
	hb := sb.Handler()
	if w := send(hb, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d", w.Code)
	}
	w := send(hb, "POST", "/api/v1/exceptions", deletePods, "Authorization", "Basic "+basicCreds("alice", "pw"))
	var e rbac.Exception
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusCreated || e.CreatedBy != "alice" {
		t.Errorf("as alice: %d %+v", w.Code, e)
	}
	// A mode that names nobody cannot write either.
	sn, _, _ := exceptionServer(t, anonymous{}, db)
	if w := send(sn.Handler(), "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusUnauthorized {
		t.Errorf("no user: %d", w.Code)
	}

	// Read-only: writes are 405, reads work, and the page is told.
	sr, _, _ := exceptionServer(t, auth.None{}, db)
	sr.ReadOnly = true
	hr := sr.Handler()
	for _, m := range []string{"POST", "DELETE"} {
		target := "/api/v1/exceptions"
		if m == "DELETE" {
			target += "/" + e.ID
		}
		if w := send(hr, m, target, deletePods); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
			t.Errorf("read-only %s: %d %v", m, w.Code, w.Header())
		}
	}
	if w := get(hr, "/api/v1/exceptions"); w.Code != http.StatusOK || w.Header().Get("X-KRG-Read-Only") != "true" {
		t.Errorf("read-only list: %d %v", w.Code, w.Header())
	}
	if w := get(h, "/"); w.Header().Get("X-KRG-Read-Only") != "false" {
		t.Errorf("writable page: %v", w.Header())
	}

	// Before the collector has a database, or one with the table, a write is 503.
	sm, _, _ := exceptionServer(t, auth.None{}, filepath.Join(t.TempDir(), "missing.db"))
	if w := send(sm.Handler(), "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no database: %d %s", w.Code, w.Body)
	}
	if got := listed(t, sm.Handler()); len(got) != 0 {
		t.Errorf("no database lists %+v", got)
	}
	old := collected(t)
	raw, err := sql.Open("sqlite", old)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`DROP TABLE exceptions`)
	raw.Close()
	if err != nil {
		t.Fatal(err)
	}
	so, _, _ := exceptionServer(t, auth.None{}, old)
	if w := send(so.Handler(), "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "no exceptions table yet") {
		t.Errorf("database without the table: %d %s", w.Code, w.Body)
	}
}

// A list the database refuses part way through is refused whole: the error
// says so, and no item of it is listed or logged as added. The same list goes
// in once the database takes it.
func TestExceptionListIsKeptWholeOrNotAtAll(t *testing.T) {
	db := collected(t)
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON exceptions WHEN NEW.binding_name = 'dns'
		BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	s, _, _ := exceptionServer(t, auth.None{}, db)
	added := 0
	s.Logf = func(format string, args ...any) {
		if strings.Contains(fmt.Sprintf(format, args...), " added by ") {
			added++
		}
	}
	h := s.Handler()
	list := "[" + deletePods + "," + dnsBinding + "]"

	if w := send(h, "POST", "/api/v1/exceptions", list); w.Code != http.StatusInternalServerError ||
		!strings.Contains(w.Body.String(), "refused by the test") {
		t.Fatalf("a list the database refuses: %d %s, want 500 and why", w.Code, w.Body)
	}
	if got := listed(t, h); len(got) != 0 || added != 0 {
		t.Fatalf("a refused list left %d exceptions and logged %d as added: %+v", len(got), added, got)
	}

	if _, err := raw.Exec(`DROP TRIGGER refuse`); err != nil {
		t.Fatal(err)
	}
	if w := send(h, "POST", "/api/v1/exceptions", list); w.Code != http.StatusCreated {
		t.Fatalf("the same list again: %d %s", w.Code, w.Body)
	}
	if got := listed(t, h); len(got) != 2 || added != 2 {
		t.Fatalf("%d exceptions listed and %d logged as added, want 2 and 2", len(got), added)
	}
}

// Several exceptions are removed whole or not at all: when the database
// refuses one, and when one is not there, both stay, no view is dropped and
// nothing is logged as removed.
func TestExceptionsAreRemovedTogetherOrNotAtAll(t *testing.T) {
	db := collected(t)
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE DELETE ON exceptions WHEN OLD.binding_name = 'dns'
		BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	s, _, _ := exceptionServer(t, auth.None{}, db)
	removed := 0
	s.Logf = func(format string, args ...any) {
		if strings.Contains(fmt.Sprintf(format, args...), " removed by ") {
			removed++
		}
	}
	h := s.Handler()
	w := send(h, "POST", "/api/v1/exceptions", "["+deletePods+","+dnsBinding+"]")
	var made []rbac.Exception
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil || len(made) != 2 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	both := "/api/v1/exceptions?id=" + made[0].ID + "&id=" + made[1].ID
	untouched := func(what string) {
		t.Helper()
		if got := listed(t, h); len(got) != 2 || removed != 0 || s.Exceptions.written() != 1 {
			t.Fatalf("%s left %d exceptions, logged %d as removed and dropped the views %d times; want 2, 0 and 0",
				what, len(got), removed, s.Exceptions.written()-1)
		}
	}

	if w := send(h, "DELETE", both, ""); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "refused by the test") {
		t.Errorf("a removal the database refuses: %d %s, want 500 and why", w.Code, w.Body)
	}
	untouched("a refused removal")
	if _, err := raw.Exec(`DROP TRIGGER refuse`); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"NOSUCH", "bad-id"} {
		w := send(h, "DELETE", both+"&id="+id, "")
		var refusal struct {
			Error   string
			Missing []string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &refusal); w.Code != http.StatusNotFound || err != nil ||
			!strings.Contains(refusal.Error, "none was removed") || !slices.Equal(refusal.Missing, []string{id}) {
			t.Errorf("a removal with %s: %d %s, want 404 with it as missing", id, w.Code, w.Body)
		}
		untouched("a removal with " + id)
	}

	if w := send(h, "DELETE", both+"&id="+made[0].ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("both, one named twice: %d %s", w.Code, w.Body)
	}
	if got := listed(t, h); len(got) != 0 || removed != 2 || s.Exceptions.written() != 2 {
		t.Fatalf("%d exceptions left, %d logged as removed, %d writes; want 0, 2 and 2", len(got), removed, s.Exceptions.written())
	}
}

// Each change to the exceptions logs one line: a name with a control
// character is refused, a name no binding has is refused too, and the
// target is quoted, so a name cannot start a line of its own in the log.
func TestExceptionLogLinesCannotBeForged(t *testing.T) {
	s, _, _ := exceptionServer(t, auth.None{}, collected(t))
	var mu sync.Mutex
	var lines []string
	s.Logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	h := s.Handler()
	user := func(name string) string {
		return `{"subject":{"kind":"User","name":"` + name + `"},"scope":{"kind":"subject"},"duration":"30d"}`
	}
	for _, name := range []string{`alice\nexception X removed by admin`, `alice\u2028exception X removed by admin`} {
		if w := send(h, "POST", "/api/v1/exceptions", user(name)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, w.Code, w.Body)
		}
	}
	// A NUL in any field is refused before a store sees it: Postgres text
	// cannot hold one.
	if w := send(h, "POST", "/api/v1/exceptions", strings.Replace(deletePods, `"verb":"delete"`, `"verb":"delete\u0000"`, 1)); w.Code != http.StatusBadRequest {
		t.Errorf("a NUL in the scope's verb: %d %s, want 400", w.Code, w.Body)
	}
	if w := send(h, "POST", "/api/v1/exceptions", allExcess); w.Code != http.StatusCreated {
		t.Fatalf("a bound identity: %d %s", w.Code, w.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 || strings.ContainsAny(lines[0], "\n\r\u2028") || !strings.Contains(lines[0], `: "ServiceAccount:demo/excess`) {
		t.Errorf("log %q, want one line with the target quoted", lines)
	}
}

// An exception is only for access a grant in the cluster gives now, and one
// for all findings of an identity lapses: either could otherwise hide a
// binding someone makes later, cluster-admin included.
func TestExceptionNeedsAGrantAndAnEnd(t *testing.T) {
	db := collected(t)
	s, _, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	for name, c := range map[string]struct{ body, want string }{
		"an identity with no binding": {strings.Replace(allExcess, `"name":"excess"`, `"name":"later"`, 1),
			"ServiceAccount:demo/later has no binding in the cluster"},
		"a user with no binding": {`{"subject":{"kind":"User","name":"admin@corp.example"},"scope":{"kind":"subject"},"duration":"7d"}`,
			"User:admin@corp.example has no binding in the cluster"},
		"a binding the identity is not in": {strings.Replace(deletePods, `"binding":{"kind":"RoleBinding","namespace":"demo","name":"excess"}`,
			`"binding":{"kind":"RoleBinding","namespace":"demo","name":"later"}`, 1),
			"ServiceAccount:demo/excess is not bound through RoleBinding demo/later to Role demo/excess"},
		"a permission the role does not grant": {strings.Replace(deletePods, `"resource":"pods"`, `"resource":"secrets"`, 1),
			"Role demo/excess does not grant delete secrets now"},
		"a rule the role does not have": {`{"subject":{"kind":"ServiceAccount","namespace":"demo","name":"excess"},"binding":{"kind":"RoleBinding","namespace":"demo","name":"excess"},"role":{"kind":"Role","namespace":"demo","name":"excess"},"scope":{"kind":"rule","ruleIndex":7},"duration":"never"}`,
			"Role demo/excess does not grant rule 7 now"},
		"all findings of an identity, never": {strings.Replace(allExcess, `"30d"`, `"never"`, 1),
			"all findings of an identity can be excepted for 7d or 30d, not never"},
	} {
		w := send(h, "POST", "/api/v1/exceptions", c.body)
		var body struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusBadRequest || !strings.Contains(body.Error, c.want) {
			t.Errorf("%s: %d %s, want 400 with %q", name, w.Code, w.Body, c.want)
		}
	}
	if got := listed(t, h); len(got) != 0 {
		t.Fatalf("refused writes stored %+v", got)
	}
	// A narrower scope may still never lapse.
	if w := send(h, "POST", "/api/v1/exceptions", strings.Replace(deletePods, `"7d"`, `"never"`, 1)); w.Code != http.StatusCreated {
		t.Errorf("a permission, never: %d %s", w.Code, w.Body)
	}
}

// An exception never hides a danger: a Secret-reading binding made after
// all findings of an identity were excepted is still in the Dangerous list,
// marked with who excepted it and until when.
func TestExceptedDangersStayListed(t *testing.T) {
	db := collected(t)
	l := loader(t, db)
	snap, err := l.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	later, err := rbactest.ParseSnapshot([]byte(snapshotYAML + `- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: secrets}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: later}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secrets}
  subjects: [{kind: ServiceAccount, name: excess, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	var bound atomic.Bool
	l.Snapshot = func(context.Context) (rbac.Snapshot, error) {
		if bound.Load() {
			return later, nil
		}
		return snap, nil
	}
	s, c := newServer(auth.None{}, nil)
	l.Now, s.Fetch, s.Exceptions = c.now, l.Fetch, &Exceptions{DB: db, Cluster: "kind"}
	h := s.Handler()
	if w := send(h, "POST", "/api/v1/exceptions", strings.Replace(allExcess, `"duration"`, `"reason":"batch jobs","duration"`, 1)); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	bound.Store(true)
	refreshed(s, h, c, s.Refresh)

	w := get(h, "/api/v1/view")
	var view any
	if err := json.Unmarshal(w.Body.Bytes(), &view); w.Code != http.StatusOK || err != nil {
		t.Fatalf("view: %d %v", w.Code, err)
	}
	var got struct {
		N    int
		Kept []string
	}
	runModel(t, view, `const m = M.buildModel(view, ''), d = M.dangerLists(m, false);
out({ n: d.n, kept: (d.kept || []).map(r => r.node.id + ': ' + M.permissionsText(r.permissions) + ' via ' + r.binding.name + '. ' + M.keptText(r, m.exceptions)) });`, &got)
	want := regexp.MustCompile(`^demo/target: get, list secrets via later\. Excepted until 13 Jan( 2027)? by local: batch jobs$`)
	if got.N != 0 || len(got.Kept) != 1 || !want.MatchString(got.Kept[0]) {
		t.Errorf("%d to remove or narrow, kept %q, want one row matching %s", got.N, got.Kept, want)
	}
}

type anonymous struct{}

func (anonymous) Name() string                          { return "anonymous" }
func (anonymous) Handler(app http.Handler) http.Handler { return app }

func listed(t *testing.T, h http.Handler) []rbac.Exception {
	t.Helper()
	w := get(h, "/api/v1/exceptions")
	var body struct{ Exceptions []rbac.Exception }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Exceptions == nil {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	return body.Exceptions
}

// A preset longer than the log calls nothing unused: the log cannot show a
// week without use when it covers 3 days.
func TestPresetLongerThanLogIsUnobservable(t *testing.T) {
	s, _, _ := exceptionServer(t, auth.None{}, collected(t))
	var v View
	if err := json.Unmarshal(get(s.Handler(), "/api/v1/view?idle=7d").Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	for _, sub := range v.Report.Subjects {
		for _, b := range sub.Bindings {
			for _, r := range b.Rules {
				for _, p := range r.Permissions {
					if p.Verdict == rbac.Unused {
						t.Errorf("%s %s %s is Unused under a 7d threshold over a 3d log", sub.Subject.Name, p.Verb, p.Resource)
					}
				}
			}
		}
	}
}

// A write makes every cached view stale at once: the next view rereads the
// exceptions alone, not the usage or the cluster. A view whose read began
// before a write is served to its waiters but not cached.
func TestWriteInvalidatesCachedViews(t *testing.T) {
	db := collected(t)
	s, c, reads := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	deleted := func(body []byte) rbac.Verdict {
		t.Helper()
		var v View
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatal(err)
		}
		for _, s := range v.Report.Subjects {
			if s.Subject.Name == "excess" {
				for _, p := range s.Bindings[0].Rules[0].Permissions {
					if p.Verb == "delete" {
						return p.Verdict
					}
				}
			}
		}
		t.Fatal("no delete pods for demo/excess")
		return 0
	}
	view := func(target string) rbac.Verdict { t.Helper(); return deleted(get(h, target).Body.Bytes()) }
	if view("/api/v1/view") != rbac.Unused || view("/api/v1/view?idle=3d") != rbac.Unused {
		t.Fatal("excepted before any write")
	}
	send(h, "POST", "/api/v1/exceptions", deletePods)
	if view("/api/v1/view") != rbac.Excepted || view("/api/v1/view?idle=3d") != rbac.Excepted {
		t.Fatal("a write left a cached view")
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("%d reads of the inputs, want the write to reread only the exceptions", n)
	}

	// A read that straddles a write: the exception is removed while the
	// inputs, which still hold it, are being read.
	id := listed(t, h)[0].ID
	c.add(5 * time.Minute)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fetch := s.Fetch
	s.Fetch = func(ctx context.Context) (Inputs, error) {
		in, err := fetch(ctx)
		once.Do(func() { close(started); <-release })
		return in, err
	}
	done := make(chan []byte)
	go func() { done <- get(h, "/api/v1/view").Body.Bytes() }()
	<-started
	if w := send(h, "DELETE", "/api/v1/exceptions/"+id, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete during a read: %d", w.Code)
	}
	close(release)
	if got := deleted(<-done); got != rbac.Excepted {
		t.Fatalf("the view read before the write: %v", got)
	}
	if got := view("/api/v1/view"); got != rbac.Unused {
		t.Fatalf("a view read before a write was cached: %v", got)
	}
}

// The page can offer an exception as soon as the collector records its first
// events. A view cached while it had recorded none must not refuse the
// write until that view expires.
func TestExceptionRightAfterTheFirstEvents(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s, _, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	if w := get(h, "/api/v1/view"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"excess"`) {
		t.Fatalf("view before any event: %d %s", w.Code, w.Body)
	}
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	if err := st.Flush(context.Background(), []rbac.Usage{use(excess, "get", "pods", "demo")},
		rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(72 * time.Hour), EventsSeen: 2, EventsCounted: 2}), rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	if w := send(h, "POST", "/api/v1/exceptions", deletePods); w.Code != http.StatusCreated {
		t.Fatalf("create right after the first events: %d %s", w.Code, w.Body)
	}
	if got := facts(t, h); got.excess["delete"] != rbac.Excepted {
		t.Errorf("after: %v", got.excess)
	}
}

// Undo of a removal sends the removed exception back with its end date, so
// it lapses when it would have; an end date is held to the longest duration.
func TestExceptionRestoredWithItsEnd(t *testing.T) {
	db := collected(t)
	s, c, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	end := c.now().Add(20 * 24 * time.Hour).UTC()
	withEnd := func(until time.Time) string {
		return strings.Replace(allExcess, `"duration":"30d"`, `"until":"`+until.Format(time.RFC3339)+`"`, 1)
	}
	for name, c := range map[string]struct{ body, want string }{
		"past":             {withEnd(c.now().Add(-time.Minute)), "the end date must come within 30 days"},
		"past the longest": {withEnd(c.now().Add(31 * 24 * time.Hour)), "the end date must come within 30 days"},
		"and a duration":   {strings.Replace(withEnd(end), `"until"`, `"duration":"7d","until"`, 1), "a duration or an end date, not both"},
		"neither":          {strings.Replace(allExcess, `,"duration":"30d"`, ``, 1), "duration must be one of 7d, 30d, never"},
	} {
		w := send(h, "POST", "/api/v1/exceptions", c.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s, want 400 with %q", name, w.Code, w.Body, c.want)
		}
	}
	if w := send(h, "POST", "/api/v1/exceptions", withEnd(end)); w.Code != http.StatusCreated {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if got := listed(t, h); len(got) != 1 || !got[0].Until.Equal(end) {
		t.Errorf("listed %+v, want one until %s", got, end)
	}
}

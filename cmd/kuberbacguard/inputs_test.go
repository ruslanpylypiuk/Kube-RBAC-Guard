package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// inputsSnapshot binds demo/app to get, list and delete pods in demo.
const inputsSnapshot = `apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata:
    name: app
    namespace: demo
    managedFields: [{manager: kubectl, operation: Update, apiVersion: rbac.authorization.k8s.io/v1, time: "2026-01-01T00:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:rules": {}}}]
  rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, delete]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata:
    name: app
    namespace: demo
    managedFields: [{manager: kubectl, operation: Update, apiVersion: rbac.authorization.k8s.io/v1, time: "2026-01-01T00:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:subjects": {}}}]
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: app, namespace: demo}]
`

// event is one Metadata-level audit event of demo/app getting a pod.
// decision "" leaves the authorizer's annotations out.
func event(i int, decision string) string {
	at := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Minute).Format("2006-01-02T15:04:05.000000Z07:00")
	e := map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprintf("id-%d", i),
		"stage": "ResponseComplete", "requestURI": "/api/v1/namespaces/demo/pods/web", "verb": "get",
		"user":                     map[string]any{"username": "system:serviceaccount:demo:app", "groups": []string{"system:serviceaccounts", "system:authenticated"}},
		"objectRef":                map[string]any{"resource": "pods", "namespace": "demo", "name": "web", "apiVersion": "v1"},
		"requestReceivedTimestamp": at, "stageTimestamp": at,
	}
	if decision != "" {
		e["annotations"] = map[string]string{"authorization.k8s.io/decision": decision, "authorization.k8s.io/reason": ""}
	}
	b, _ := json.Marshal(e)
	return string(b)
}

func events(n int, decision string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = event(i, decision)
	}
	return out
}

// reads makes the events of lines get, list and watch in turn, so the log
// lacks no kind of request.
func reads(lines []string) []string {
	for i := range lines {
		lines[i] = strings.Replace(lines[i], `"verb":"get"`, `"verb":"`+[]string{"get", "list", "watch"}[i%3]+`"`, 1)
	}
	return lines
}

// collectLines collects lines as an audit log, once, and returns the
// database and what collect logged.
func collectLines(t *testing.T, lines []string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(audit, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	db := filepath.Join(dir, "kbg.db")
	if err := runCollect(context.Background(), []string{"--mode", "file", "--audit-log", audit, "--follow=false", "--no-snapshot",
		"--metrics-listen", "", "--cluster", "demo", "--db", db}); err != nil {
		t.Fatal(err)
	}
	return db, logged.String()
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func reportOn(db, snapshot string, extra ...string) (string, error) {
	var out bytes.Buffer
	err := runReport(context.Background(), append([]string{"--db", db, "--cluster", "demo", "--snapshot-file", snapshot}, extra...), &out)
	return out.String(), err
}

// A log that credits no request proves nothing: report refuses, says why,
// and prints no report whose every permission would read Unused.
func TestReportRefusesWhenNoRequestWasCounted(t *testing.T) {
	snapshot := writeFile(t, "rbac.yaml", inputsSnapshot)
	for _, tc := range []struct {
		name   string
		lines  []string
		logged string
		why    []string
	}{
		{"no decision annotation", events(20, ""),
			"20 events seen: 0 counted, 0 denied, 20 ignored (20 without an authorizer decision",
			[]string{"none of the 20 events", "authorization.k8s.io/decision", "audit log"}},
		{"not an audit event", []string{`{"foo":1}`},
			"1 events seen: 0 counted, 0 denied, 1 ignored (1 without an authorizer decision",
			[]string{"none of the 1 events", "authorization.k8s.io/decision"}},
		{"every request denied", events(3, "forbid"),
			"3 events seen: 0 counted, 3 denied, 0 ignored",
			[]string{"none of the 3 events", "3 denied"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, logged := collectLines(t, tc.lines)
			if !strings.Contains(logged, tc.logged) {
				t.Errorf("collect logged %q, want %q", logged, tc.logged)
			}
			if !strings.Contains(logged, "warning: none of the") {
				t.Errorf("collect did not warn that nothing was counted: %q", logged)
			}
			for _, format := range []string{"markdown", "json"} {
				out, err := reportOn(db, snapshot, "--format", format)
				if err == nil {
					t.Fatalf("%s: report succeeded on a log that counted nothing:\n%s", format, out)
				}
				for _, want := range tc.why {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%s: error %q lacks %q", format, err, want)
					}
				}
				if out != "" {
					t.Errorf("%s: report printed %q", format, out)
				}
			}
		})
	}
}

// A log in which most requests carry no decision credits only a few, so the
// report says so loudly, in Markdown and JSON, and the counts add up.
func TestReportWarnsWhenMostRequestsWereNotCredited(t *testing.T) {
	snapshot := writeFile(t, "rbac.yaml", inputsSnapshot)
	db, logged := collectLines(t, reads(append(events(2, "allow"), events(8, "")[2:]...)))
	if want := "8 events seen: 2 counted, 0 denied, 6 ignored (6 without an authorizer decision"; !strings.Contains(logged, want) {
		t.Errorf("collect logged %q, want %q", logged, want)
	}
	if !strings.Contains(logged, "warning: Most requests") {
		t.Errorf("collect did not warn: %q", logged)
	}
	md, err := reportOn(db, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| Window | Events seen | Counted | Denied | Ignored | Sources |",
		"| 8 | 2 | 0 | 6 |",
		"Ignored events: 6 without an authorizer decision (annotation authorization.k8s.io/decision).",
		"> **Warning:** Most requests in the log credited no one: 6 of 8",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	js, err := reportOn(db, snapshot, "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Warnings []string `json:"warnings"`
		Window   struct {
			EventsSeen, EventsCounted, EventsDenied, EventsUndecided int64
		} `json:"window"`
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "6 of 8") {
		t.Errorf("json warnings %q", r.Warnings)
	}
	if w := r.Window; w.EventsSeen != 8 || w.EventsCounted != 2 || w.EventsUndecided != 6 {
		t.Errorf("json window %+v", w)
	}
}

// A snapshot without RBAC objects, such as an audit log or an empty List
// passed by mistake, is refused instead of reading as a cluster where
// nothing is granted.
func TestReportRefusesSnapshotWithoutRBAC(t *testing.T) {
	lines := events(4, "allow")
	db, _ := collectLines(t, lines)
	for name, content := range map[string]string{
		"audit log":  strings.Join(lines, "\n"),
		"empty list": "apiVersion: v1\nkind: List\nitems: []\n",
		"empty file": "",
	} {
		out, err := reportOn(db, writeFile(t, "snap", content))
		if err == nil || !strings.Contains(err.Error(), "no Role, ClusterRole, RoleBinding or ClusterRoleBinding") {
			t.Errorf("%s: got %v, want a refusal\n%s", name, err, out)
		}
		if name == "audit log" && err != nil && !strings.Contains(err.Error(), "4 Event") {
			t.Errorf("%s: error %q does not say what the file holds", name, err)
		}
	}
}

// Requests credited to subjects that no binding of the snapshot names, by
// name or group, suggest a snapshot of another cluster.
func TestReportWarnsWhenCountedSubjectsHaveNoBinding(t *testing.T) {
	db, _ := collectLines(t, reads(events(4, "allow")))
	other := strings.ReplaceAll(inputsSnapshot, "name: app, namespace: demo}]", "name: web, namespace: shop}]")
	md, err := reportOn(db, writeFile(t, "rbac.yaml", other))
	if err != nil {
		t.Fatal(err)
	}
	if want := "> **Warning:** 1 subject made allowed requests but no binding in the RBAC snapshot names it or a group it was seen in: ServiceAccount:demo/app."; !strings.Contains(md, want) {
		t.Errorf("markdown lacks %q:\n%s", want, md)
	}
	md, err = reportOn(db, writeFile(t, "rbac.yaml", inputsSnapshot))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md, "Warning") {
		t.Errorf("a matching snapshot warns:\n%s", md)
	}
}

// failedAuth is the event the API server logs for a request that failed
// authentication: one ResponseStarted stage with code 401, no user and no
// annotations, since the request never reached the authorizer.
func failedAuth(i int) string {
	at := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000000Z07:00")
	b, _ := json.Marshal(map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprintf("authn-%d", i),
		"stage": "ResponseStarted", "requestURI": "/api/v1/namespaces/demo/configmaps?watch=true", "verb": "watch",
		"user": map[string]any{}, "sourceIPs": []string{"10.0.0.1"},
		"objectRef":                map[string]any{"resource": "configmaps", "namespace": "demo", "apiVersion": "v1"},
		"responseStatus":           map[string]any{"metadata": map[string]any{}, "code": 401},
		"requestReceivedTimestamp": at, "stageTimestamp": at,
	})
	return string(b)
}

// Requests that failed authentication never reach the authorizer, so they
// carry no decision and use no permission. A log full of them is not a
// broken audit pipeline: collect and report break them out and do not warn.
func TestFailedAuthenticationIsNotUncredited(t *testing.T) {
	snapshot := writeFile(t, "rbac.yaml", inputsSnapshot)
	lines := reads(events(2, "allow"))
	for i := range 8 {
		lines = append(lines, failedAuth(i))
	}
	db, logged := collectLines(t, lines)
	if want := "10 events seen: 2 counted, 0 denied, 8 ignored (8 that failed authentication (code 401)"; !strings.Contains(logged, want) {
		t.Errorf("collect logged %q, want %q", logged, want)
	}
	if strings.Contains(logged, "warning:") {
		t.Errorf("collect warned about failed authentication: %q", logged)
	}
	md, err := reportOn(db, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Ignored events: 8 that failed authentication (code 401)"; !strings.Contains(md, want) {
		t.Errorf("markdown lacks %q:\n%s", want, md)
	}
	if strings.Contains(md, "Warning") || strings.Contains(md, "authorization.k8s.io/decision") {
		t.Errorf("markdown warns about failed authentication:\n%s", md)
	}
	js, err := reportOn(db, snapshot, "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Warnings []string `json:"warnings"`
		Window   struct {
			EventsSeen, EventsCounted, EventsUndecided, EventsUnauthenticated int64
		} `json:"window"`
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	if w := r.Window; len(r.Warnings) != 0 || w.EventsSeen != 10 || w.EventsCounted != 2 || w.EventsUndecided != 0 || w.EventsUnauthenticated != 8 {
		t.Errorf("json warnings %q, window %+v", r.Warnings, w)
	}

	// With nothing counted the report still refuses, but does not send the
	// admin to check the audit pipeline.
	db, logged = collectLines(t, lines[2:])
	if !strings.Contains(logged, "warning: none of the 8 events") || strings.Contains(logged, "authorization.k8s.io/decision") {
		t.Errorf("collect logged %q", logged)
	}
	if _, err := reportOn(db, snapshot); err == nil || strings.Contains(err.Error(), "authorization.k8s.io/decision") {
		t.Errorf("report error %v", err)
	}
}

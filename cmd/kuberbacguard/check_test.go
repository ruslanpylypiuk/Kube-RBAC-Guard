package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

const excessRole = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: excess, namespace: demo}
rules:
- {apiGroups: [""], resources: [pods], verbs: [get, list, watch, create, delete]}
- {apiGroups: [""], resources: [secrets], verbs: [get]}
- {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
`

// everLag lets a check read the fixture, whose log ended on 2026-12-08.
const everLag = "876000h"

func TestCheckExitCodes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	snapshot, err := filepath.Abs(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	same := write("same.yaml", excessRole)
	noExec := write("no-exec.yaml", strings.Replace(excessRole, "[get, create]}\n", "[get]}\n", 1))
	noCreate := write("no-create.yaml", strings.Replace(excessRole, "watch, create, delete", "watch", 1))
	listSecrets := write("list-secrets.yaml", strings.Replace(excessRole, "[secrets], verbs: [get]", "[secrets], verbs: [get, list]", 1))
	dangling := write("dangling.yaml", "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: new, namespace: demo}\nroleRef: {kind: Role, name: none}\n")
	other := write("other.yaml", "kind: ConfigMap\nmetadata: {name: x}\n")
	unread := write("unread.yaml", "a: {{ .Values.x }}\n")
	base := []string{"check", "--db", fixtureDB(t), "--cluster", "fixture", "--snapshot-file", snapshot, "--max-audit-lag", everLag}

	for name, tc := range map[string]struct {
		args           []string
		code           int
		stdout, stderr string
	}{
		"no change":           {[]string{"--after", same}, 0, "No recorded request would be refused.", ""},
		"unused taken away":   {[]string{"--after", noCreate}, 0, "takes away", ""},
		"a used one":          {[]string{"--after", noExec}, 1, "ServiceAccount:demo/excess  create pods/exec", "check: 1 recorded request would be refused"},
		"the role deleted":    {[]string{"--deleted", same}, 1, "FAILS", "8 recorded requests would be refused, for 5 permissions"},
		"deleted and after":   {[]string{"--deleted", same, "--after", same, "--strict"}, 0, "every object is as in the cluster", ""},
		"a new danger listed": {[]string{"--after", listSecrets}, 0, "High  ServiceAccount:demo/excess", ""},
		"below --fail-on":     {[]string{"--after", listSecrets, "--fail-on", "critical"}, 0, "High  ServiceAccount:demo/excess", ""},
		"at --fail-on":        {[]string{"--after", listSecrets, "--fail-on", "HIGH"}, 1, "FAILS", "check: 1 new grant is High or worse"},
		"dangling":            {[]string{"--after", dangling}, 0, "It names Role demo/none", ""},
		"dangling, strict":    {[]string{"--after", dangling, "--strict"}, 1, "FAILS", "check: 1 binding would not apply"},

		"a stale log":       {[]string{"--after", same, "--max-audit-lag", "26h"}, 2, "NO ANSWER", "the audit log ends at Dec 8 00:00 UTC"},
		"a short log":       {[]string{"--after", same, "--idle", "720h"}, 2, "NO ANSWER", "less than the 30d idle threshold"},
		"no RBAC":           {[]string{"--after", other}, 2, "", "ClusterRoleBinding in --after other.yaml"},
		"a failed render":   {[]string{"--after", other, "--deleted", same}, 2, "", "pass --deleted alone"},
		"nothing deleted":   {[]string{"--deleted", other}, 2, "", "ClusterRoleBinding in --deleted other.yaml"},
		"a template":        {[]string{"--after", unread}, 2, "", "render a Helm chart"},
		"a missing file":    {[]string{"--after", "none.yaml"}, 2, "", "check: --after: "},
		"another cluster":   {[]string{"--after", same, "--cluster", "x"}, 2, "", `no events recorded for cluster "x"`},
		"unwritable output": {[]string{"--after", same, "--out", "none/x"}, 2, "", "none/x"},
		"no manifests":      {nil, 2, "", "pass --after"},
		"stdin twice":       {[]string{"--after", "-", "--deleted", "-"}, 2, "", "only once"},
		"no such level":     {[]string{"--after", same, "--fail-on", "low"}, 2, "", "--fail-on must be critical, high or medium"},
		"no such format":    {[]string{"--after", same, "--format", "yaml"}, 2, "", "--format must be"},
	} {
		stdout, stderr, code := kbg(t, dir, append(base[:len(base):len(base)], tc.args...)...)
		if code != tc.code || !strings.Contains(stdout, tc.stdout) || !strings.Contains(stderr, tc.stderr) || (tc.stderr == "") != (stderr == "") || (tc.stdout == "") != (stdout == "") {
			t.Errorf("%s: exit %d, want %d\nstdout, want %q: %.400s\nstderr, want %q: %s", name, code, tc.code, tc.stdout, stdout, tc.stderr, stderr)
		}
	}
}

// Kustomize output comes on standard input, for the cluster as its API shows it.
func TestCheckReadsStdinAndTheAPI(t *testing.T) {
	args := idleArgs(t, 20*day)
	run := func(in string, extra ...string) (report.Check, error) {
		t.Helper()
		var out bytes.Buffer
		err := runCheck(context.Background(), append(args[:len(args):len(args)], append(extra, "--after", "-", "--format", "json")...), strings.NewReader(in), &out)
		return decode[report.Check](t, out.String()), err
	}
	noGet := strings.Replace(excessRole, "[get, list, watch, create, delete]", "[list, watch]", 1)
	noNamespace := strings.Replace(noGet, ", namespace: demo", "", 1)
	c, err := run(noNamespace, "--namespace", "demo")
	if err == nil || errors.As(err, new(noAnswer)) || c.Result != report.CheckFails || len(c.Refused) != 1 || c.Refused[0].Verb != "get" || c.Refused[0].Resource != "pods" {
		t.Errorf("get pods taken away: %v, %+v", err, c.Refused)
	}
	// Its last get was 10 days before the end: --idle asks about the last 7.
	if c, err := run(noGet, "--idle", "168h"); err != nil || c.Result != report.CheckPasses || c.IdleSeconds != int64(7*day/time.Second) {
		t.Errorf("with --idle 168h: %v, %+v", err, c.Refused)
	}
	end := now()
	now = func() time.Time { return end.Add(time.Hour) }
	if c, err := run(noGet); !errors.As(err, new(noAnswer)) || c.Result != report.CheckUnknown || len(c.Refused) > 0 || !strings.Contains(c.Reasons[0], "1h before RBAC was read") {
		t.Errorf("an hour after the log's end: %v, %+v", err, c.Reasons)
	}
}

// report --fail-on fails on what Remove first lists, and gives no answer where
// nothing can read Unused. Without it the exit code says only whether there
// is a report.
func TestReportFailOn(t *testing.T) {
	dir := t.TempDir()
	snapshot, err := os.ReadFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	untracked := strings.ReplaceAll(string(snapshot), "managedFields:", "ignored:")
	for name, text := range map[string]string{"rbac.yaml": string(snapshot), "untracked.yaml": untracked} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"report", "--db", fixtureDB(t), "--cluster", "fixture"}
	for name, tc := range map[string]struct {
		args   []string
		code   int
		stderr string
	}{
		"without it":     {[]string{"--snapshot-file", "rbac.yaml"}, 0, ""},
		"above all":      {[]string{"--snapshot-file", "rbac.yaml", "--fail-on", "critical"}, 0, ""},
		"at a level":     {[]string{"--snapshot-file", "rbac.yaml", "--fail-on", "medium"}, 1, "under Remove first"},
		"a short log":    {[]string{"--snapshot-file", "rbac.yaml", "--fail-on", "critical", "--idle", "720h"}, 2, "less than the 30d idle threshold"},
		"untracked":      {[]string{"--snapshot-file", "untracked.yaml", "--fail-on", "critical"}, 2, "nothing reads Unused"},
		"no RBAC":        {[]string{"--snapshot-file", "none.yaml", "--fail-on", "critical"}, 2, "none.yaml"},
		"no RBAC, no it": {[]string{"--snapshot-file", "none.yaml"}, 1, "none.yaml"},
		"no such level":  {[]string{"--snapshot-file", "rbac.yaml", "--fail-on", "severe"}, 2, "--fail-on must be"},
	} {
		stdout, stderr, code := kbg(t, dir, append(base[:len(base):len(base)], tc.args...)...)
		if code != tc.code || !strings.Contains(stderr, tc.stderr) || (tc.stderr == "") != (stderr == "") {
			t.Errorf("%s: exit %d, want %d; stderr %q, want %q", name, code, tc.code, stderr, tc.stderr)
		}
		if report := strings.Contains(stdout, "# KubeRBACGuard report"); report != (!strings.Contains(strings.Join(tc.args, " "), "none.yaml") && !strings.Contains(stderr, "must be")) {
			t.Errorf("%s: a report was written: %v", name, report)
		}
	}
}

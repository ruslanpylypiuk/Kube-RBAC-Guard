package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const everythingPolicy = "apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [RequestReceived]\nrules: [{level: Metadata}]\n"

// doctorSetup is a setup that is in order: the RBAC in a file, an audit log
// that ended a second ago, its policy, and a database that recorded the log.
func doctorSetup(t *testing.T) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	lines := reads(events(60, "allow"))
	last := time.Date(2026, 12, 15, 0, 59, 1, 0, time.UTC)
	old := now
	now = func() time.Time { return last }
	t.Cleanup(func() { now = old })
	db, _ := collectLines(t, lines)
	for name, text := range map[string]string{
		"audit.log": strings.Join(lines, "\n") + "\n", "rbac.yaml": inputsSnapshot, "policy.yaml": everythingPolicy,
		"undated.yaml": strings.ReplaceAll(inputsSnapshot, "managedFields", "other"),
		"reads.yaml":   strings.Replace(everythingPolicy, "[{level: Metadata}]", "[{level: None, verbs: [get]}, {level: Metadata}]", 1),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, []string{"--db", db, "--cluster", "demo", "--snapshot-file", filepath.Join(dir, "rbac.yaml"),
		"--audit-log", filepath.Join(dir, "audit.log"), "--audit-policy-file", filepath.Join(dir, "policy.yaml")}
}

func TestDoctor(t *testing.T) {
	mainProcess = filepath.Join(t.TempDir(), "none")
	dir, base := doctorSetup(t)
	for name, tc := range map[string]struct {
		args  []string
		fails string // the check that fails, if one does
		says  string
	}{
		"in order":                  {nil, "", "0 failed"},
		"RBAC without a date":       {[]string{"--snapshot-file", filepath.Join(dir, "undated.yaml")}, "managedFields", "kubectl get"},
		"no RBAC file":              {[]string{"--snapshot-file", filepath.Join(dir, "none")}, "RBAC file", "no such file"},
		"no log":                    {[]string{"--audit-log", filepath.Join(dir, "none")}, "audit log", "no such file"},
		"the policy drops reads":    {[]string{"--audit-policy-file", filepath.Join(dir, "reads.yaml")}, "policy in force", "20 of 60 events"},
		"a policy that is not read": {[]string{"--audit-policy-file", filepath.Join(dir, "rbac.yaml")}, "audit policy", "not an audit.k8s.io/v1 Policy"},
		"no such database":          {[]string{"--db", filepath.Join(dir, "none.db")}, "", "none.db does not exist yet"},
		"another cluster name":      {[]string{"--cluster", "prod"}, "", "It has clusters demo"},
	} {
		var out bytes.Buffer
		err := runDoctor(t.Context(), append(base[:len(base):len(base)], tc.args...), &out)
		if (err != nil) != (tc.fails != "") || errors.As(err, new(usageError)) {
			t.Errorf("%s: %v\n%s", name, err, out.String())
		}
		if !strings.Contains(out.String(), tc.says) || !strings.Contains(out.String(), "FAIL  "+tc.fails) && tc.fails != "" {
			t.Errorf("%s: want a failed %q that says %q\n%s", name, tc.fails, tc.says, out.String())
		}
	}
}

func TestDoctorExitCodes(t *testing.T) {
	dir := t.TempDir()
	stdout, stderr, code := kbg(t, dir, "doctor")
	if code != 1 || !strings.Contains(stdout, "FAIL  API") || !strings.Contains(stdout, "WARN  audit log") || !strings.Contains(stdout, "WARN  audit policy") ||
		!strings.Contains(stdout, "WARN  database") || !strings.Contains(stderr, "doctor: 1 of 4 checks failed") {
		t.Errorf("with nothing set up: exit %d\n%s%s", code, stdout, stderr)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("doctor wrote %v", left)
	}
	for _, args := range [][]string{{"--mode", "x"}, {"--mode", "file"}, {"--mode", "eks"}, {"--mode", "webhook"}, {"--no-such-flag"}} {
		if stdout, _, code := kbg(t, dir, append([]string{"doctor"}, args...)...); code != 2 || stdout != "" {
			t.Errorf("%s: exit %d, %q", args, code, stdout)
		}
	}
}

func TestDoctorEKS(t *testing.T) {
	mainProcess = filepath.Join(t.TempDir(), "none")
	end := time.Now()
	srv := httptest.NewServer(newFakeLogs(end.Add(-time.Hour), end))
	defer srv.Close()
	awsEnv(t, srv.URL)
	args := []string{"--eks-cluster", "demo", "--snapshot-file", writeFile(t, "rbac.yaml", inputsSnapshot), "--db", filepath.Join(t.TempDir(), "none.db")}
	var out bytes.Buffer
	if err := runDoctor(context.Background(), args, &out); err != nil || !strings.Contains(out.String(), "PASS  audit log      /aws/eks/demo/cluster in us-west-2: ") {
		t.Errorf("%v\n%s", err, out.String())
	}
	srv.Close()
	out.Reset()
	if err := runDoctor(context.Background(), args, &out); err == nil || !strings.Contains(out.String(), "logs:FilterLogEvents") {
		t.Errorf("a log that cannot be read: %v\n%s", err, out.String())
	}
}

// In the chart's container the collector is process 1, and doctor checks what
// it was started with.
func TestDoctorTakesTheFlagsOfTheCollector(t *testing.T) {
	old := mainProcess
	defer func() { mainProcess = old }()
	run := func(given []string, line ...string) (took []string, db, cluster string, insecure bool) {
		mainProcess = writeFile(t, "cmdline", strings.Join(line, "\x00")+"\x00")
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		fs.StringVar(&db, "db", "kuberbacguard.db", "")
		fs.StringVar(&cluster, "cluster", "default", "")
		fs.BoolVar(&insecure, "insecure-http", false, "")
		if err := fs.Parse(given); err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		return collectorFlags(fs, set), db, cluster, insecure
	}
	collector := []string{"/usr/local/bin/kuberbacguard", "collect", "--mode=webhook", "--cluster=prod", "--flush-interval", "10s", "--insecure-http", "-db", "/data/rbac.db"}
	if took, db, cluster, insecure := run(nil, collector...); db != "/data/rbac.db" || cluster != "prod" || !insecure ||
		!slices.Equal(took, []string{"--cluster=prod", "--insecure-http=true", "--db=/data/rbac.db"}) {
		t.Errorf("took %q: db %s, cluster %s, insecure %t", took, db, cluster, insecure)
	}
	if took, db, cluster, _ := run([]string{"--cluster", "mine"}, collector...); db != "/data/rbac.db" || cluster != "mine" || len(took) != 2 {
		t.Errorf("a flag that was given is replaced: took %q, db %s, cluster %s", took, db, cluster)
	}
	for _, other := range [][]string{{"/sbin/init"}, {"/usr/local/bin/kuberbacguard", "serve", "--db=/data/rbac.db"}, {"/bin/other", "collect", "--db=x"}} {
		if took, db, _, _ := run(nil, other...); took != nil || db != "kuberbacguard.db" {
			t.Errorf("%q is no collector, and gives %q", other, took)
		}
	}
}

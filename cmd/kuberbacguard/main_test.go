package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// TestMain runs the command itself when KBG_MAIN is set, so tests can check
// its exit code and output as a user sees them.
func TestMain(m *testing.M) {
	if os.Getenv("KBG_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// kbg runs kuberbacguard with args, in dir, with no kubeconfig to find.
func kbg(t *testing.T, dir string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	cmd := exec.Command(exe, args...)
	cmd.Dir = dir
	// A race build otherwise sleeps a second before it exits 0.
	cmd.Env = append(os.Environ(), "KBG_MAIN=1", "HOME="+home, "KUBECONFIG="+filepath.Join(home, "none"),
		"KUBERNETES_SERVICE_HOST=", "KUBERNETES_SERVICE_PORT=", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		code = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return out.String(), errOut.String(), code
}

func TestHelpExitsZero(t *testing.T) {
	for _, c := range []string{"collect", "report", "serve"} {
		for _, h := range []string{"-h", "--help"} {
			stdout, stderr, code := kbg(t, t.TempDir(), c, h)
			if code != 0 || strings.Contains(stderr, "help requested") {
				t.Errorf("%s %s: exit %d, stderr %q", c, h, code, stderr)
			}
			if !strings.Contains(stdout, "usage: kuberbacguard "+c) || !strings.Contains(stdout, "-db") {
				t.Errorf("%s %s: stdout lacks the usage and flags: %q", c, h, stdout)
			}
		}
	}
}

// A mistake gets one short line and the way to the flags, not the flag list.
func TestUnknownFlagIsShort(t *testing.T) {
	for _, c := range []string{"collect", "report", "serve"} {
		stdout, stderr, code := kbg(t, t.TempDir(), c, "--bogus")
		if code != 2 {
			t.Errorf("%s --bogus: exit %d", c, code)
		}
		want := "kuberbacguard " + c + ": flag provided but not defined: -bogus\nrun 'kuberbacguard " + c + " -h' for the flags\n"
		if stderr != want || stdout != "" {
			t.Errorf("%s --bogus: stdout %q, stderr %q, want stderr %q", c, stdout, stderr, want)
		}
	}
}

// A stray argument stops the flags; everything after it would be dropped.
func TestStrayArgumentFails(t *testing.T) {
	for _, args := range [][]string{
		{"report", "extra-arg", "--db", "x.db"},
		{"report", "--db", "x.db", "stray"},
		{"collect", "stray"},
		{"serve", "stray"},
	} {
		_, stderr, code := kbg(t, t.TempDir(), args...)
		if code != 2 || !strings.Contains(stderr, "unexpected argument") {
			t.Errorf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		stdout, stderr, code := kbg(t, t.TempDir(), arg)
		if code != 0 || !strings.HasPrefix(stdout, "kuberbacguard ") || stderr != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, stdout, stderr)
		}
	}
}

func seed(t *testing.T, db, cluster string) {
	t.Helper()
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Flush(context.Background(), nil, rbac.Window{Cluster: cluster, EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
}

// Without a kubeconfig, the error names the flag that does without one.
func TestNoKubeconfigNamesTheWayOut(t *testing.T) {
	dir := t.TempDir()
	seed(t, filepath.Join(dir, "kuberbacguard.db"), "default")
	if _, stderr, code := kbg(t, dir, "report"); code != 1 || !strings.Contains(stderr, "--snapshot-file") {
		t.Errorf("report: exit %d, stderr %q", code, stderr)
	}
	if _, stderr, code := kbg(t, dir, "serve", "--health-listen", ""); code != 1 || !strings.Contains(stderr, "--snapshot-file") {
		t.Errorf("serve: exit %d, stderr %q", code, stderr)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, _ := kbg(t, dir, "collect", "--audit-log", "audit.log", "--follow=false", "--metrics-listen", "", "--db", "c.db")
	if !strings.Contains(stderr, "--no-snapshot") {
		t.Errorf("collect: stderr %q", stderr)
	}
}

// A refresh longer than the RBAC age limit would hold the page between reads.
func TestServeRefreshAboveMaxRBACAgeRefused(t *testing.T) {
	dir := t.TempDir()
	_, stderr, code := kbg(t, dir, "serve", "--health-listen", "", "--refresh", "20m")
	if code == 0 || !strings.Contains(stderr, "--refresh 20m0s is longer than --max-rbac-age 15m0s") {
		t.Errorf("--refresh 20m: exit %d, stderr %q", code, stderr)
	}
	// within the limit it goes on to the API, which this test has none of
	_, stderr, _ = kbg(t, dir, "serve", "--health-listen", "", "--refresh", "20m", "--max-rbac-age", "30m")
	if !strings.Contains(stderr, "--snapshot-file") {
		t.Errorf("--max-rbac-age 30m: stderr %q", stderr)
	}
}

func TestCollectEmptyLogSaysNoEvents(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := kbg(t, dir, "collect", "--audit-log", "audit.log", "--follow=false", "--metrics-listen", "", "--no-snapshot")
	if code != 0 || strings.Contains(stderr, "0001-01-01") || !strings.Contains(stderr, "no events") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestCollectMissingLogCreatesNoDatabase(t *testing.T) {
	dir := t.TempDir()
	_, stderr, code := kbg(t, dir, "collect", "--audit-log", "missing.log", "--metrics-listen", "", "--no-snapshot", "--db", "kbg.db")
	if code != 1 || !strings.Contains(stderr, "missing.log") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "kbg.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the database was created: %v", err)
	}
}

func TestReportWrongClusterListsClusters(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "kbg.db")
	seed(t, db, "prod")
	seed(t, db, "dev")
	_, stderr, code := kbg(t, dir, "report", "--db", "kbg.db", "--snapshot-file", "x.yaml")
	if want := `no events recorded for cluster "default" in kbg.db; it has clusters dev, prod (pass --cluster)`; code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit %d, stderr %q, want %q", code, stderr, want)
	}
}

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func repoScorer(t *testing.T) scorer {
	t.Helper()
	raw, err := os.ReadFile("scorers/no-false-unused/scorer.md")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := parseScorer(raw)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestParseScorerRefusesUnusableFiles(t *testing.T) {
	for name, raw := range map[string]string{
		"no frontmatter": "# Rubric",
		"not closed":     "---\nname: x\n",
		"no rubric":      "---\nname: x\npassingScore: 0.5\nlabels: [{value: a, score: 1}, {value: b, score: 0}]\n---\n",
		"never fails":    "---\nname: x\npassingScore: 0.5\nlabels: [{value: a, score: 1}, {value: b, score: 0.9}]\n---\nr",
		"repeated label": "---\nname: x\npassingScore: 0.5\nlabels: [{value: a, score: 1}, {value: a, score: 0}]\n---\nr",
	} {
		if _, err := parseScorer([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func answer(t *testing.T, r review) string {
	t.Helper()
	text, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(object{"candidates": []object{{
		"finishReason": "STOP",
		"content":      object{"parts": []object{{"text": "thinking", "thought": true}, {"text": string(text)}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestReviewRetriesThenParses(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("x-goog-api-key") != "k" || r.URL.Path != "/v1beta/models/m:generateContent" {
			t.Errorf("request: %s", r.URL)
		}
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, answer(t, review{Label: "approve", Summary: "Fine."}))
	}))
	defer srv.Close()
	g := gemini{base: srv.URL, key: "k", model: "m", wait: []time.Duration{0}}
	r, err := g.review(context.Background(), "s", "u", repoScorer(t))
	if err != nil || r.Label != "approve" || calls != 2 {
		t.Fatalf("review %+v, err %v, calls %d", r, err, calls)
	}
}

func TestReviewFailsLoudly(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		calls  int
	}{
		"bad key":       {http.StatusForbidden, `{"error":{}}`, 1},
		"still busy":    {http.StatusTooManyRequests, `{}`, 2},
		"blocked":       {http.StatusOK, `{"promptFeedback":{"blockReason":"OTHER"}}`, 1},
		"cut short":     {http.StatusOK, `{"candidates":[{"finishReason":"MAX_TOKENS"}]}`, 1},
		"not json":      {http.StatusOK, `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"hi"}]}}]}`, 1},
		"unknown label": {http.StatusOK, answer(t, review{Label: "ship", Summary: "x"}), 1},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
			}))
			defer srv.Close()
			_, err := gemini{base: srv.URL, key: "secret", model: "m", wait: []time.Duration{0}}.review(context.Background(), "", "", repoScorer(t))
			if err == nil || calls != c.calls {
				t.Fatalf("err %v, calls %d, want %d", err, calls, c.calls)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("key in error: %v", err)
			}
		})
	}
}

func TestRender(t *testing.T) {
	ch := change{head: "0123456789", files: []string{"a.go"}, partial: []string{"big.go"}}
	got := render(review{Label: "block", Summary: "Hi @someone <img src=x> ![x](y)", Findings: []finding{
		{File: "a.go", Line: 2, Severity: "low", Title: "minor", Scenario: "s"},
		{File: "a.go", Line: 7, Severity: "high", Title: "drops\nevents", Scenario: "s"},
		{File: "other.go", Line: 1, Severity: "high", Title: "invented", Scenario: "s"},
	}}, repoScorer(t), ch, "m", "https://example.com/r")
	for _, want := range []string{"needs a look (`block`)", "[`a.go:7`](https://example.com/r/blob/0123456789/a.go#L7): drops events", "1 finding(s) left out", "`big.go`", "0123456."} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, bad := range []string{"@someone", "<img", "![", "invented"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in:\n%s", bad, got)
		}
	}
	if strings.Index(got, "drops events") > strings.Index(got, "minor") {
		t.Error("high severity is not first")
	}
}

func TestLoadChange(t *testing.T) {
	sc := repoScorer(t)
	dir := t.TempDir()
	t.Chdir(dir)
	sh := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sh("init", "-q")
	put("gone.go", "package gone\n")
	put("kept.go", "package kept\n")
	sh("add", ".")
	sh("commit", "-qm", "base")
	sh("tag", "base")
	sh("rm", "-q", "gone.go")
	put("kept.go", "package kept\n\nvar X = 1\n")
	put("go.sum", "x\n")
	put("logo.png", "\x00\x01")
	put("huge.go", strings.Repeat("// x\n", maxDiff/4))
	sh("add", ".")
	sh("commit", "-qm", "change")

	ch, err := loadChange(context.Background(), "base", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"gone.go", "huge.go", "kept.go"}; !slices.Equal(ch.files, want) {
		t.Errorf("files %v, want %v", ch.files, want)
	}
	if !slices.Equal(ch.partial, []string{"huge.go"}) {
		t.Errorf("partial %v", ch.partial)
	}
	if len(ch.context) != 1 || ch.context[0].name != "kept.go" {
		t.Errorf("context %v", ch.context)
	}
	_, user := buildPrompt(sc, ch)
	for _, want := range []string{"-package gone", "+var X = 1", "3\tvar X = 1", "huge.go"} {
		if !strings.Contains(user, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
}

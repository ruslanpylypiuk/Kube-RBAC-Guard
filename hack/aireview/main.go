// Command aireview asks a Gemini model to review a branch against a scorer
// rubric and writes the result as Markdown. It is advisory: findings never
// make it fail, only a review that could not run does.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"strings"
	"time"
)

const (
	maxDiff    = 400 << 10
	maxContext = 800 << 10
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "aireview:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	base := flag.String("base", "origin/main", "commit the branch is compared with")
	head := flag.String("head", "HEAD", "commit to review")
	scorerPath := flag.String("scorer", "hack/aireview/scorers/no-false-unused/scorer.md", "rubric, in Open Factory Spec scorer format")
	model := flag.String("model", "gemini-4-hydrogen", "Gemini model id")
	repoURL := flag.String("repo-url", "", "repository URL that findings link to")
	out := flag.String("out", "", "write the review here instead of stdout")
	dry := flag.Bool("print-prompt", false, "print the prompt and exit without calling the model")
	flag.Parse()

	raw, err := os.ReadFile(*scorerPath)
	if err != nil {
		return err
	}
	sc, err := parseScorer(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", *scorerPath, err)
	}
	ch, err := loadChange(ctx, *base, *head)
	if err != nil {
		return err
	}
	if len(ch.files) == 0 {
		return write(*out, "### AI review\n\nNothing to review: only generated or binary files changed.\n")
	}
	system, user := buildPrompt(sc, ch)
	if *dry {
		return write(*out, system+"\n\n"+user)
	}
	key := os.Getenv("GEMINI_API_KEY")
	if key == "" {
		return errors.New("GEMINI_API_KEY is not set")
	}
	g := gemini{base: "https://generativelanguage.googleapis.com", key: key, model: *model, wait: []time.Duration{10 * time.Second, 30 * time.Second, time.Minute}}
	rev, err := g.review(ctx, system, user, sc)
	if err != nil {
		return err
	}
	return write(*out, render(rev, sc, ch, *model, *repoURL))
}

func write(file, s string) error {
	if file == "" {
		_, err := fmt.Print(s)
		return err
	}
	return os.WriteFile(file, []byte(s), 0o600)
}

// change is what the reviewer sees of a branch.
type change struct {
	head    string
	files   []string
	diff    string
	context []sourceFile
	// partial lists files whose diff or full text did not fit.
	partial []string
}

type sourceFile struct{ name, text string }

func loadChange(ctx context.Context, base, head string) (change, error) {
	sha, err := git(ctx, "rev-parse", "--verify", head+"^{commit}")
	if err != nil {
		return change{}, err
	}
	ch := change{head: strings.TrimSpace(sha)}
	span := base + "..." + ch.head
	stat, err := git(ctx, "diff", "--numstat", "-z", "--no-renames", span)
	if err != nil {
		return change{}, err
	}
	deleted, err := git(ctx, "diff", "--name-only", "-z", "--no-renames", "--diff-filter=D", span)
	if err != nil {
		return change{}, err
	}
	gone := map[string]bool{}
	for _, f := range strings.Split(deleted, "\x00") {
		gone[f] = true
	}
	ch.files = reviewable(stat)

	var diff strings.Builder
	size := 0
	for _, f := range ch.files {
		d, err := git(ctx, "diff", "--no-renames", "--no-ext-diff", "--no-color", span, "--", ":(literal)"+f)
		if err != nil {
			return change{}, err
		}
		if diff.Len()+len(d) > maxDiff {
			ch.partial = append(ch.partial, f)
			continue
		}
		diff.WriteString(d)
		if gone[f] {
			continue
		}
		text, err := git(ctx, "show", ch.head+":"+f)
		if err != nil {
			return change{}, err
		}
		if size+len(text) > maxContext {
			ch.partial = append(ch.partial, f)
			continue
		}
		size += len(text)
		ch.context = append(ch.context, sourceFile{f, text})
	}
	ch.diff = diff.String()
	return ch, nil
}

// reviewable picks the text files worth a review from `git diff --numstat -z`.
func reviewable(numstat string) []string {
	var out []string
	for _, rec := range strings.Split(numstat, "\x00") {
		f := strings.SplitN(rec, "\t", 3)
		if len(f) != 3 || f[0] == "-" { // "-" marks a binary file
			continue
		}
		name := f[2]
		switch {
		case path.Base(name) == "go.sum", path.Ext(name) == ".svg", path.Ext(name) == ".excalidraw", strings.Contains(name, "testdata/fuzz/"):
			continue
		}
		out = append(out, name)
	}
	return out
}

func git(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- no shell; refs come from the workflow
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

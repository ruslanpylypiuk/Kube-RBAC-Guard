package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// policyFlag is the help of --audit-policy-file where a report is made.
const policyFlag = "the audit policy the API server runs with (its --audit-policy-file): what it may keep out of the log reads Unobservable; added to those that collect --audit-policy-file stored"

// readPolicy reads the audit policy in the file at path. One that cannot be
// read leaves no answer: without it a permission may read Unused only because
// its requests are not logged.
func readPolicy(path string) ([]rbac.AuditPolicy, error) {
	if path == "" {
		return nil, nil
	}
	p, err := auditpolicy.ReadFile(path)
	if err != nil {
		return nil, noAnswer{err}
	}
	return []rbac.AuditPolicy{{Policy: p.Text()}}, nil
}

// noAnswer is why a gate, check or report --fail-on, neither passes nor
// fails: exit code 2, while 1 is a finding.
type noAnswer struct{ error }

func (e noAnswer) Unwrap() error { return e.error }

func runCheck(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	in := inputFlags(fs)
	fs.Lookup("max-audit-lag").Usage = "give no answer when the audit log ends this long before RBAC was read from the API, or this long ago with --snapshot-file: requests since then are not in it"
	var after, deleted []string
	paths := func(to *[]string) func(string) error {
		return func(s string) error { *to = append(*to, s); return nil }
	}
	fs.Func("after", "`path` of the RBAC manifests to check, as they will be applied: a file, a directory, or - for stdin; repeat it for more", paths(&after))
	fs.Func("deleted", "`path` of manifests whose RBAC objects the change deletes, unless --after has them too; repeat it for more", paths(&deleted))
	namespace := fs.String("namespace", "", "namespace of the Roles and RoleBindings that name none, as in kubectl apply -n")
	failOn := fs.String("fail-on", "", "also fail on a new permission that the catalogue of dangerous ones rates critical, high or medium, or worse (default: list them only)")
	strict := fs.Bool("strict", false, "also fail when the change takes away what the log cannot say is unused, and on a binding that would not apply or has no role")
	format := fs.String("format", "text", "output format: text, markdown (for a comment on a pull request) or json")
	out := fs.String("out", "", "output file (default stdout)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	write, ok := map[string]func(io.Writer, report.Check) error{
		"text": report.WriteCheckText, "markdown": report.WriteCheckMarkdown, "json": report.WriteCheckJSON}[*format]
	if !ok {
		return usageError{"check", errors.New("--format must be text, markdown or json")}
	}
	level, err := parseLevel(*failOn)
	if err != nil {
		return usageError{"check", err}
	}
	all := slices.Concat(after, deleted)
	if len(all) == 0 {
		return usageError{"check", errors.New("pass --after with the RBAC manifests to check, or --deleted")}
	}
	if i := slices.Index(all, "-"); i >= 0 && slices.Contains(all[i+1:], "-") {
		return usageError{"check", errors.New("standard input can be read only once")}
	}

	set, gone, err := readChange(after, deleted, stdin, *namespace)
	if err != nil {
		return noAnswer{fmt.Errorf("check: %w", err)}
	}
	l, err := in.load(ctx, "check")
	if err != nil {
		return noAnswer{err}
	}
	opts := l.options()
	if why := staleLog(l, *in.maxAuditLag); why != "" {
		opts.Hold = append(opts.Hold, why)
	}
	if why := report.Uncredited(l.window); why != "" {
		opts.Hold = append(opts.Hold, why)
	}
	change := analyze.Check(l.snap, l.snap.With(set, gone), l.usage, l.window, opts)
	c := report.BuildCheck(change, report.CheckRules{FailOn: level, Strict: *strict}, l.fromFile, now())
	if err := writeOutput(*out, stdout, func(w io.Writer) error { return write(w, c) }); err != nil {
		return noAnswer{fmt.Errorf("check: %w", err)}
	}
	why := fmt.Errorf("check: %s", strings.Join(c.Reasons, "; "))
	switch c.Result {
	case report.CheckFails:
		return why
	case report.CheckUnknown:
		return noAnswer{why}
	}
	return nil
}

// readChange reads the objects that the change sets, and the names of those
// it deletes.
func readChange(after, deleted []string, stdin io.Reader, namespace string) (set rbac.Snapshot, gone []rbac.ObjectRef, err error) {
	if set, err = kube.ReadManifests(after, stdin, namespace); err != nil {
		return set, nil, fmt.Errorf("--after: %w", err)
	}
	removed, err := kube.ReadManifests(deleted, stdin, namespace)
	if err != nil {
		return set, nil, fmt.Errorf("--deleted: %w", err)
	}
	// With --deleted, a render that failed would read as a change that deletes
	// everything.
	stays, none := set.Refs(), "no Role, ClusterRole, RoleBinding or ClusterRoleBinding in %s: check the path, or the command that renders the manifests"
	if len(after) > 0 && len(stays) == 0 {
		return set, nil, fmt.Errorf(none+". If the change deletes them all, pass --deleted alone", "--after "+strings.Join(after, ", "))
	}
	if len(deleted) > 0 && len(removed.Refs()) == 0 && len(stays) == 0 {
		return set, nil, fmt.Errorf(none, "--deleted "+strings.Join(deleted, ", "))
	}
	gone = slices.DeleteFunc(removed.Refs(), func(r rbac.ObjectRef) bool { return slices.Contains(stays, r) })
	return set, gone, nil
}

// staleLog says why the log is too old to check a change against RBAC from a
// file, which has no time to measure from.
func staleLog(l loaded, limit time.Duration) string {
	lag := now().Sub(l.window.End)
	if !l.fromFile || lag <= limit {
		return ""
	}
	return fmt.Sprintf("the audit log ends at %s, %s ago: requests since then are not in it. Run collect, copy the database again, or pass --max-audit-lag %dh to accept that",
		report.Stamp(l.window.End), analyze.Short(lag), lag/time.Hour+1)
}

// parseLevel reads the value of --fail-on. It is zero for none.
func parseLevel(s string) (rbac.RiskLevel, error) {
	if s == "" {
		return 0, nil
	}
	for l := rbac.Medium; l <= rbac.Critical; l++ {
		if strings.EqualFold(s, l.String()) {
			return l, nil
		}
	}
	return 0, errors.New("--fail-on must be critical, high or medium")
}

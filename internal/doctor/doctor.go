// Package doctor checks a setup before anyone trusts its report: that the RBAC
// can be read and dated, that the audit log arrives and shows every request,
// and that the database can be used. It writes nothing anywhere.
package doctor

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Status is the outcome of a check. The zero Status is no outcome.
type Status int

const (
	Pass Status = iota + 1
	// Warn is something that makes an answer weaker, or that was not checked.
	Warn
	// Fail is something that leaves no answer, or a wrong one.
	Fail
)

func (s Status) String() string { return [...]string{"", "PASS", "WARN", "FAIL"}[s] }

// Check is what was found of one thing.
type Check struct {
	Name   string
	Status Status
	Found  string
	// Fix is what to do about it, or what else to know, in one or more lines.
	Fix string
}

func pass(name, format string, args ...any) Check {
	return Check{Name: name, Status: Pass, Found: fmt.Sprintf(format, args...)}
}

func warn(name, found, fix string) Check { return Check{name, Warn, found, fix} }

func fail(name, found, fix string) Check { return Check{name, Fail, found, fix} }

// Failed counts the checks that failed.
func Failed(checks []Check) int { return count(checks, Fail) }

func count(checks []Check, s Status) (n int) {
	for _, c := range checks {
		if c.Status == s {
			n++
		}
	}
	return n
}

// Write prints one line per check, with what to do on a line of its own, and
// how many there are of each kind.
func Write(w io.Writer, checks []Check) error {
	var b strings.Builder
	width := 0
	for _, c := range checks {
		width = max(width, len(c.Name))
	}
	for _, c := range checks {
		fmt.Fprintf(&b, "%s  %-*s  %s\n", c.Status, width, c.Name, c.Found)
		if c.Fix == "" {
			continue
		}
		for line := range strings.SplitSeq(c.Fix, "\n") {
			fmt.Fprintf(&b, "      %-*s  %s\n", width, "", line)
		}
	}
	fmt.Fprintf(&b, "\n%d passed, %d to look at, %d failed\n", count(checks, Pass), count(checks, Warn), count(checks, Fail))
	_, err := io.WriteString(w, b.String())
	return err
}

// maxLag is how long ago the log may end before a report proposes nothing, the
// default of --max-audit-lag.
const maxLag = 15 * time.Minute

// some joins the first few of a list, and says how many more there are.
func some(list []string) string {
	const shown = 3
	if len(list) <= shown {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(list[:shown], ", "), len(list)-shown)
}

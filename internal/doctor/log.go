package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
)

// Sample is the end of an audit log, in the order it was written.
type Sample struct {
	Events []*auditv1.Event
	// Malformed counts the lines that are no event.
	Malformed int
}

func (s *Sample) add(line []byte, at time.Time) {
	switch ev, how := audit.Decode(line, at); how {
	case audit.Malformed:
		s.Malformed++
	default:
		s.Events = append(s.Events, ev)
	}
}

const (
	sampleBytes = 8 << 20
	// A search of CloudWatch Logs asks for the last sampleSpan, and at most
	// samplePages of it: they share the account's quota with everyone.
	sampleSpan  = 15 * time.Minute
	samplePages = 10
)

// SampleFile reads the last 8 MiB of the audit log at path.
func SampleFile(path string) (Sample, error) {
	var s Sample
	f, err := os.Open(path) //nolint:gosec // G304: the path is an operator-supplied flag
	if err != nil {
		return s, err
	}
	defer f.Close()
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return s, err
	}
	from := max(0, end-sampleBytes)
	data := make([]byte, end-from)
	if _, err := f.ReadAt(data, from); err != nil && !errors.Is(err, io.EOF) {
		return s, err
	}
	if from > 0 { // the first line may have lost its start
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	lines := bytes.Split(data, []byte("\n"))
	for _, line := range lines[:len(lines)-1] { // the last one may still be written
		if len(bytes.TrimSpace(line)) > 0 {
			s.add(line, time.Time{})
		}
	}
	return s, nil
}

// SampleSearch reads what a provider's log service has of the last minutes.
func SampleSearch(ctx context.Context, log source.LogSearch, now time.Time, wait time.Duration) (Sample, error) {
	var s Sample
	for page, token := 0, ""; page < samplePages; page++ {
		p, err := log.Search(ctx, now.Add(-sampleSpan).UnixMilli(), now.UnixMilli(), token)
		if err != nil {
			return s, err
		}
		for _, r := range p.Records {
			s.add([]byte(r.Message), time.UnixMilli(r.Time))
		}
		if token = p.Next; token == "" {
			break
		}
		select {
		case <-ctx.Done():
			return s, ctx.Err()
		case <-time.After(wait):
		}
	}
	return s, nil
}

const (
	auditLog = "audit log"
	// disorder is how far from the order they were written in the times of one
	// log's events are. The collector's maxBackdate is the same.
	disorder = 10 * time.Minute
	// skew is how far the API server's clock may be ahead of this one.
	skew = 5 * time.Minute
)

// Log checks what the sample of the audit log called name shows.
func Log(name string, s Sample, now time.Time) []Check {
	if len(s.Events) == 0 {
		what := name + " holds no audit event"
		if s.Malformed > 0 {
			what = fmt.Sprintf("%s holds no audit event, and %d lines that are none", name, s.Malformed)
		}
		return []Check{fail(auditLog, what, "Check that the API server runs with --audit-policy-file and logs to this place, with --audit-log-format=json, its default.")}
	}
	var (
		w            = rbac.Window{EventsSeen: int64(len(s.Events)), EventsMalformed: int64(s.Malformed)}
		future, back int
		latest, last time.Time // of all events, and of those not in the future
	)
	n := audit.NewNormalizer("", nil, nil, 0)
	for _, ev := range s.Events {
		at := ev.StageTimestamp.Time
		if at.IsZero() {
			at = ev.RequestReceivedTimestamp.Time
		}
		switch {
		case at.After(now.Add(skew)):
			future++
			latest = maxTime(latest, at)
		case at.Before(last.Add(-disorder)):
			back++
		default:
			last = maxTime(last, at)
		}
		switch outcome, _ := n.Normalize(ev); outcome {
		case audit.Counted:
			w.EventsCounted++
		case audit.Denied:
			w.EventsDenied++
		case audit.Duplicate:
			w.EventsDuplicate++
		case audit.Ignored:
			w.EventsReceived++
		case audit.Unauthenticated:
			w.EventsUnauthenticated++
		default:
			w.EventsUndecided++
		}
	}

	var checks []Check
	switch {
	case s.Malformed > len(s.Events):
		checks = append(checks, fail(auditLog, fmt.Sprintf("%s: %d of %d lines at its end are no audit events", name, s.Malformed, s.Malformed+len(s.Events)),
			"Check that this is the audit log, and that the API server writes it with --audit-log-format=json, its default."))
	case !last.IsZero() && now.Sub(last) > maxLag:
		checks = append(checks, warn(auditLog, fmt.Sprintf("%s: the last event is of %s, %s ago", name, report.Stamp(last), analyze.Short(now.Sub(last))),
			"Check that this is the log the API server writes now. A report proposes nothing while the log ends more than 15 minutes ago."))
	default:
		checks = append(checks, pass(auditLog, "%s: %d events at its end, the last one %s ago", name, len(s.Events), analyze.Short(max(0, now.Sub(last)))))
	}

	const decisions = "decisions"
	if why := report.NothingCounted(w); why != "" {
		checks = append(checks, fail(decisions, upper(why), "Until requests are credited there is nothing to report."))
	} else if why := report.Uncredited(w); why != "" {
		checks = append(checks, fail(decisions, why, "Do not trust Unused until this is solved."))
	} else {
		checks = append(checks, pass(decisions, "%d of %d requests carry the authorizer's decision", w.EventsCounted+w.EventsDenied, w.EventsCounted+w.EventsDenied+w.EventsUndecided))
	}

	const times = "event times"
	switch {
	case future > 0:
		checks = append(checks, fail(times, fmt.Sprintf("%d of %d events are dated in the future, the latest %s: the window would end there, and what is used today would look idle", future, len(s.Events), report.Stamp(latest)),
			"Set the clock of the API server's machine, or of this one. Do not collect a log with such events: start again after them."))
	case back > 0:
		checks = append(checks, warn(times, fmt.Sprintf("%d of %d events are dated more than %s before one written earlier", back, len(s.Events), analyze.Short(disorder)),
			"Check the clock of the API server's machine, and that the log is of one server. Such events count as use, and do not make the window longer."))
	default:
		checks = append(checks, pass(times, "in order, and none in the future"))
	}
	return checks
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func upper(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

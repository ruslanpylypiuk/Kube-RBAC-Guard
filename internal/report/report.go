// Package report renders an analysis as stable JSON or as Markdown.
package report

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

type Report struct {
	Cluster     string      `json:"cluster"`
	GeneratedAt time.Time   `json:"generatedAt"`
	Window      rbac.Window `json:"window"`
	// IdleSeconds is the idle threshold the verdicts were judged by. It is
	// left out for the whole window.
	IdleSeconds int64 `json:"idleSeconds,omitempty"`
	// Warnings say the inputs may not support the findings. They come first.
	Warnings   []string `json:"warnings,omitempty"`
	Confidence []string `json:"confidence"`
	// Dating is set while the dates of the grants rest on the objects' own
	// times for part of the window.
	Dating  *Dating `json:"dating,omitempty"`
	Summary Summary `json:"summary"`
	// Risks lists the dangerous permissions, to look at first.
	Risks rbac.Risks `json:"risks"`
	// RemovableBindings come first: they are the cheapest removals.
	RemovableBindings []analyze.Removal `json:"removableBindings"`
	// DanglingBindings name roles that do not exist: whoever creates one
	// grants it to the binding's subjects at once.
	DanglingBindings []rbac.DanglingBinding `json:"danglingBindings"`
	Subjects         []SubjectReport        `json:"subjects"`
	ExcludedSubjects int                    `json:"excludedSubjects"`
	// ManagedBindings counts the bindings left out of RemovableBindings
	// because Kubernetes manages them.
	ManagedBindings int `json:"managedBindings"`
	// Exceptions are the exceptions in force; an Excepted permission names
	// one of them by ID.
	Exceptions []rbac.Exception `json:"exceptions,omitempty"`
}

// Dating says what the dates of the grants rest on.
type Dating struct {
	// From is the cluster's first read by a collector, and Unbroken the read
	// that ended the latest stretch without one, From while there was none.
	From     rbac.Date `json:"from"`
	Unbroken rbac.Date `json:"unbroken"`
	// Weak counts the permissions that read Unused, and may be newer than
	// they read.
	Weak int `json:"weak"`
}

// Summary counts grants (one rule through one binding for one subject) by verdict.
type Summary struct {
	Grants       int `json:"grants"`
	Used         int `json:"used"`
	Unused       int `json:"unused"`
	Unobservable int `json:"unobservable"`
	Redundant    int `json:"redundant"`
	Excepted     int `json:"excepted,omitempty"`
}

type SubjectReport struct {
	Subject rbac.Subject `json:"subject"`
	// System is true when the default exclusion list matched the subject. It
	// is set only in a report built with analyze.Options.IncludeSystem and
	// never changes a verdict.
	System   bool            `json:"system"`
	Bindings []BindingReport `json:"bindings"`
}

type BindingReport struct {
	Binding rbac.ObjectRef `json:"binding"`
	Role    rbac.ObjectRef `json:"role"`
	// Managed is set when Kubernetes maintains the binding or its role.
	Managed Managed      `json:"managed,omitzero"`
	Rules   []RuleReport `json:"rules"`
}

// Managed says which of a binding and its role are built into Kubernetes
// (label kubernetes.io/bootstrapping=rbac-defaults or annotation
// rbac.authorization.kubernetes.io/autoupdate=true). Kubernetes relies on
// them, so neither is proposed for removal or narrowing.
type Managed struct {
	Binding bool `json:"binding,omitempty"`
	Role    bool `json:"role,omitempty"`
}

type RuleReport struct {
	RuleIndex      int               `json:"ruleIndex"`
	Rule           rbacv1.PolicyRule `json:"rule"`
	AggregatedFrom []rbac.RuleRef    `json:"aggregatedFrom,omitempty"`
	Verdict        rbac.Verdict      `json:"verdict"`
	MatchedCount   int64             `json:"matchedCount"`
	ObservedVerbs  []string          `json:"observedVerbs,omitempty"`
	Permissions    []rbac.Permission `json:"permissions"`
	Reason         string            `json:"reason,omitempty"`
	CoveredBy      []rbac.GrantRef   `json:"coveredBy,omitempty"`
	Note           string            `json:"note,omitempty"`
	// StaysInRole: other bindings of the role use or except this unused rule,
	// so it stays in the role; remove the subject from the binding instead.
	StaysInRole bool             `json:"staysInRole,omitempty"`
	Suggestion  *rbac.Suggestion `json:"suggestion,omitempty"`
}

// Build arranges findings per subject, per binding, per role, per rule.
func Build(res analyze.Result, generatedAt time.Time) Report {
	r := Report{
		Cluster:           res.Window.Cluster,
		GeneratedAt:       generatedAt.UTC(),
		Window:            res.Window,
		IdleSeconds:       int64(res.Idle / time.Second),
		Confidence:        confidence(res.Window, res.Dating, res.Workloads),
		RemovableBindings: res.Removals,
		DanglingBindings:  res.Dangling,
		ExcludedSubjects:  res.Excluded,
		ManagedBindings:   res.ManagedBindings,
		Exceptions:        res.Exceptions,
		Risks:             res.Risks,
	}
	for _, list := range []*[]rbac.RiskRow{&r.Risks.Remove, &r.Risks.Narrow, &r.Risks.Review, &r.Risks.Kept} {
		if *list == nil {
			*list = []rbac.RiskRow{}
		}
	}
	if r.Risks.Catalogue == nil {
		r.Risks.Catalogue = map[string]string{}
	}
	// why nothing is proposed comes first
	r.Warnings = append(r.Warnings, res.Held...)
	if res.Untracked {
		r.Warnings = append(r.Warnings, "No object of the RBAC snapshot has managedFields, so nothing reads Unused: a rule or a subject added inside the window would not show. "+
			"Write the file with "+rbac.SnapshotCommand+".")
	}
	if w := Uncredited(res.Window); w != "" {
		r.Warnings = append(r.Warnings, w)
	}
	if w := Unseen(res.Window); w != "" {
		r.Warnings = append(r.Warnings, w)
	}
	if w := unboundWarning(res.Unbound); w != "" {
		r.Warnings = append(r.Warnings, w)
	}
	for _, s := range res.Masks {
		r.Confidence = append(r.Confidence, s.String()+" may act as anyone, by a wildcard, and the audit policy keeps requests of it out of the log. What others are used for through it does not show, and can read Unused.")
	}
	if res.Young > 0 && res.Idle == 0 {
		r.Confidence = append(r.Confidence, youngLine(res.Young, res.Window))
	}
	if n := len(r.Exceptions); n > 0 {
		r.Confidence = append(r.Confidence, fmt.Sprintf("%s never-used permissions that someone expects to be used rarely; those read Excepted and are never proposed for removal. Report with --ignore-exceptions to see them as Unused.",
			count(n, "exception keeps", "exceptions keep")))
	}
	if r.RemovableBindings == nil {
		r.RemovableBindings = []analyze.Removal{}
	}
	if r.DanglingBindings == nil {
		r.DanglingBindings = []rbac.DanglingBinding{}
	}
	findings := slices.Clone(res.Findings)
	slices.SortFunc(findings, func(a, b rbac.Finding) int { return rbac.CompareGrants(a.Grant, b.Grant) })
	for _, f := range findings {
		g := f.Grant
		if n := len(r.Subjects); n == 0 || r.Subjects[n-1].Subject != g.Subject {
			r.Subjects = append(r.Subjects, SubjectReport{Subject: g.Subject, System: f.System})
		}
		sr := &r.Subjects[len(r.Subjects)-1]
		if n := len(sr.Bindings); n == 0 || sr.Bindings[n-1].Binding != g.Binding || sr.Bindings[n-1].Role != g.Role {
			sr.Bindings = append(sr.Bindings, BindingReport{Binding: g.Binding, Role: g.Role,
				Managed: Managed{Binding: res.Managed[g.Binding], Role: res.Managed[g.Role]}})
		}
		br := &sr.Bindings[len(sr.Bindings)-1]
		br.Rules = append(br.Rules, RuleReport{
			RuleIndex: g.RuleIndex, Rule: g.Rule, AggregatedFrom: g.AggregatedFrom, Verdict: f.Verdict,
			MatchedCount: f.MatchedCount, ObservedVerbs: f.ObservedVerbs, Permissions: f.Permissions, Reason: f.Reason,
			CoveredBy: f.CoveredBy, Note: f.Note, StaysInRole: f.StaysInRole, Suggestion: f.Suggestion,
		})
		r.Summary.Grants++
		switch f.Verdict {
		case rbac.Used:
			r.Summary.Used++
		case rbac.Unused:
			r.Summary.Unused++
		case rbac.Unobservable:
			r.Summary.Unobservable++
		case rbac.Redundant:
			r.Summary.Redundant++
		case rbac.Excepted:
			r.Summary.Excepted++
		}
	}
	if r.Subjects == nil {
		r.Subjects = []SubjectReport{}
	}
	if d := res.Dating; d != (analyze.Dating{}) && analyze.InsideWindow(d.Unbroken, res.Window) {
		r.Dating = &Dating{From: d.From, Unbroken: d.Unbroken, Weak: unused(findings)}
		if r.Dating.Weak > 0 {
			r.Confidence = append(r.Confidence, datingLine(d, r.Dating.Weak, res.Window))
		}
	}
	return r
}

// unused counts the permissions that read Unused.
func unused(findings []rbac.Finding) (n int) {
	for _, f := range findings {
		for _, p := range f.Permissions {
			if p.Verdict == rbac.Unused {
				n++
			}
		}
	}
	return n
}

// datingLine says for which part of the window the objects' own times are all
// that dates the weak permissions, and what those can miss.
func datingLine(d analyze.Dating, weak int, w rbac.Window) string {
	of := "permissions that read Unused rest on the managedFields time of their roles and bindings"
	if weak == 1 {
		of = "permission that reads Unused rests on the managedFields time of its role and binding"
	}
	var parts []string
	missed := "A permission removed and added back in it may be newer than it reads."
	if analyze.InsideWindow(d.From, w) {
		parts = append(parts, "the part of the window before "+Stamp(d.From.At)+", when a collector first read this cluster's RBAC")
		missed = "A later write can set that time back, so such a permission may be newer than it reads."
	}
	switch {
	case d.Unbroken == d.From:
	case d.Unbroken.By != rbac.ByReader:
		parts = append(parts, "a stretch that ended at "+Stamp(d.Unbroken.At)+", in which no collector read this cluster's RBAC")
	case d.Gap > 0:
		parts = append(parts, "the time since the collector's last read, which is longer ago than "+analyze.AtLeast(d.Gap))
	default:
		parts = append(parts, "the time since the collector's last read, which is dated after the database's own time")
	}
	return fmt.Sprintf("The %d %s for %s. %s", weak, of, strings.Join(parts, ", and for "), missed)
}

// changesDoc is the section on how a change of a grant is dated, and missed.
const changesDoc = "https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/internals/verdicts/#when-a-grant-last-changed"

func confidence(w rbac.Window, d analyze.Dating, workloads rbac.Workloads) []string {
	first := fmt.Sprintf("Usage was observed from %s (%s). A permission used less often than that, such as by %s, shows as Unused.",
		period(w.Start, w.End), analyze.Short(w.End.Sub(w.Start)), rareUse(workloads))
	if !w.ObservedFrom.IsZero() {
		first = fmt.Sprintf("A permission counts as used only if it was used in the last %s before the window's end, from %s; the collector observed from %s. A permission idle for longer, such as one used by %s, shows as Unused. Request counts include earlier requests of the same kind.",
			analyze.Short(w.End.Sub(w.Start)), period(w.Start, w.End), Stamp(w.ObservedFrom), rareUse(workloads))
	}
	first += uncovered(w)
	dates := "A grant whose role or binding last changed inside the window, by its managedFields, reads Unobservable, and so does one whose ServiceAccount the log shows created in it. " +
		"A change is missed when a later write put an older time back there, as kubectl apply --server-side and Flux can: a permission added that way still reads Unused. See " + changesDoc
	if d != (analyze.Dating{}) {
		dates = "A permission or a subject that a collector first read in its role or binding inside the window reads Unobservable, and so does what a ServiceAccount holds that the log shows created in it. " +
			"One that was gone and back between two reads of the collector" + apart(d.Gap) + " keeps its older date. A namespace created after a binding to its group, and a ServiceAccount whose creation the log lacks, have no date. Each of these can still read Unused. See " + changesDoc
	}
	out := []string{
		first,
		"Only requests in the API server audit log count. " + policyLine(w),
		"Unobservable grants may be needed although the log shows no use: their use is not credited to the subject, or comes only at a restart or from a workload that did not run. They are never proposed for removal.",
		dates,
	}
	if s := analyze.Unlisted(workloads); s != "" {
		out = append(out, s)
	}
	return append(out, DataLoss(w)...)
}

// policyLine says what is known of the requests the audit policy skips.
func policyLine(w rbac.Window) string {
	known := w.PoliciesInForce()
	if len(known) == 0 {
		return "The audit policy must log every request at Metadata level; anything it skips looks unused. Give the policy to collect with --audit-policy-file, and that reads Unobservable instead."
	}
	line := "What the audit policy may keep out of it reads Unobservable, with the rule that does."
	if since := slices.MinFunc(known, func(a, b rbac.AuditPolicy) int { return a.First.Compare(b.First) }).First; since.After(w.Start) {
		line += " The policy is known since " + Stamp(since) + "; what an earlier one skipped looks unused."
	}
	return line
}

// rareUse is an example of a use that a window can miss without a word. What
// a CronJob needs is not one when CronJobs were listed.
func rareUse(workloads rbac.Workloads) string {
	const runbook = "a disaster recovery runbook"
	if slices.Contains(workloads.Listed(), "cronjobs") {
		return runbook
	}
	return "a monthly CronJob or " + runbook
}

// uncovered says how much of the window the log covers, if not all of it.
func uncovered(w rbac.Window) string {
	covered, unread, quiet := w.Coverage()
	if covered >= w.End.Sub(w.Start) {
		return ""
	}
	var lacks []string
	if quiet > 0 {
		lacks = append(lacks, "nothing was written for "+analyze.Short(quiet)+" (the API server was stopped or was not logging)")
	}
	if unread > 0 {
		lacks = append(lacks, analyze.Short(unread)+" was not read")
	}
	return " The log covers " + analyze.Short(covered) + " of it: " + strings.Join(lacks, " and ") + "."
}

func apart(gap time.Duration) string {
	if gap == 0 {
		return ""
	}
	return ", which are at most " + analyze.Short(gap) + " apart,"
}

// youngLine says how to have n permissions judged that were granted, or may
// have been, inside the window: the start of a whole window never passes that.
func youngLine(n int, w rbac.Window) string {
	const week = 7 * 24 * time.Hour
	then := ""
	if covered, _, _ := w.Coverage(); covered < week {
		then = "once the log covers 7 days, "
	}
	return fmt.Sprintf("%s role, binding or ServiceAccount was created or changed inside the %s window. "+
		"A report without --idle reads the whole window, where that never ends: %spass --idle %dh to judge the last 7 days alone.",
		count(n, "permission reads Unobservable because its", "permissions read Unobservable because their"), analyze.Short(w.End.Sub(w.Start)), then, week/time.Hour)
}

// DataLoss lists what the collector missed in the window, one line per
// cause; activity it missed may show as Unused. The confidence lines end
// with them.
func DataLoss(w rbac.Window) []string {
	var out []string
	if len(w.NamedResources) == 0 {
		out = append(out, "Object names were not recorded, so every grant with resourceNames is Unobservable.")
	}
	var gaps, quiet, classes []string
	for _, g := range w.Gaps {
		switch {
		case !g.Overlaps(w.Start, w.End):
		case g.Quiet:
			quiet = append(quiet, period(g.From, g.To))
		case g.Class == "":
			gaps = append(gaps, gapText(g))
		default:
			classes = append(classes, gapText(g))
		}
	}
	if len(gaps) > 0 {
		out = append(out, fmt.Sprintf("The collector could not read %s of the log; activity in those gaps is missing and may show as Unused: %s",
			count(len(gaps), "part", "parts"), some(gaps)))
	}
	if len(quiet) > 0 {
		out = append(out, fmt.Sprintf("%s no record, so the API server was stopped or was not logging; that time does not count as observed: %s",
			count(len(quiet), "stretch of the log holds", "stretches of the log hold"), some(quiet)))
	}
	if len(classes) > 0 {
		out = append(out, fmt.Sprintf("%s one kind of request while others arrived; permissions of that kind read Unobservable: %s",
			count(len(classes), "stretch of the log lacks", "stretches of the log lack"), some(classes)))
	}
	if n := w.EventsTruncated; n > 0 {
		out = append(out, fmt.Sprintf("%s cut short by the log service and lost the authorizer's decision; each was counted as an allowed request of its user, verb and object.",
			count(n, "log line was", "log lines were")))
	}
	if !w.Settled.IsZero() && w.Settled.Before(w.End) {
		out = append(out, fmt.Sprintf("Records dated after %s that reached the log late are not read yet; requests in them may show as Unused until they are.", Stamp(w.Settled)))
	}
	if n := w.WebhookBatches.Rejected; n > 0 {
		out = append(out, fmt.Sprintf("%s rejected as malformed or too large. The API server retries a rejected batch for about 90 seconds and then drops it, so their events are missing and may show as Unused.",
			count(n, "distinct webhook batch was", "distinct webhook batches were")))
	}
	if n := w.WebhookBatches.Throttled; n > 0 {
		deliveries := "deliveries were"
		if n == 1 {
			deliveries = "delivery was"
		}
		out = append(out, fmt.Sprintf("%d webhook %s refused with 429 because the collector was busy (each attempt counts). The API server retries them for about 4 minutes; a batch refused on every attempt is dropped, so some events may be missing and may show as Unused.", n, deliveries))
	}
	if n := w.EventsMalformed; n > 0 {
		out = append(out, readUnits(n, w.Sources)+".")
	}
	return out
}

// readUnits says that n of what the sources read, log lines, webhook
// events or both, were not audit events.
func readUnits(n int64, sources []string) string {
	unit, units := "log line", "log lines"
	switch hook := slices.Contains(sources, "webhook"); {
	case hook && len(sources) > 1:
		unit, units = "log line or webhook event", "log lines or webhook events"
	case hook:
		unit, units = "webhook event", "webhook events"
	}
	return count(n, unit+" was not a valid audit event and was skipped", units+" were not valid audit events and were skipped")
}

// count puts n before one or many, as n says.
func count[N int | int64](n N, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// some joins the first few of a list, and says how many more there are.
func some(list []string) string {
	const shown = 5
	if len(list) <= shown {
		return strings.Join(list, "; ")
	}
	return strings.Join(list[:shown], "; ") + fmt.Sprintf("; and %d more", len(list)-shown)
}

// decisionHint says where a missing authorizer decision comes from.
const decisionHint = "The API server adds " + audit.DecisionAnnotation + " to every event it logs at level Metadata or above: " +
	"check that the collector reads the API server's own audit log and that nothing on the way drops annotations."

func ignored(w rbac.Window) int64 { return w.EventsSeen - w.EventsCounted - w.EventsDenied }

// Ignored says how many events credited no one, and why, one phrase per
// reason, so that with the counted and denied events they add up to the
// events seen.
func Ignored(w rbac.Window) []string {
	var out []string
	add := func(n int64, why string) {
		if n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, why))
		}
	}
	add(w.EventsUndecided, "without an authorizer decision (annotation "+audit.DecisionAnnotation+")")
	add(w.EventsUnauthenticated, "that failed authentication (code 401), so no authorizer saw them")
	add(w.EventsReceived, "at stage RequestReceived, whose request counts at a later stage")
	add(w.EventsDuplicate, "later stages of requests already counted")
	add(ignored(w)-w.EventsUndecided-w.EventsUnauthenticated-w.EventsReceived-w.EventsDuplicate, "not broken down by the version that recorded them")
	return out
}

// NothingCounted explains why a window that saw events but credited no
// request proves nothing: a report of it would call every permission
// Unused. It is empty for any other window.
func NothingCounted(w rbac.Window) string {
	if w.EventsSeen == 0 || w.EventsCounted > 0 {
		return ""
	}
	why := Ignored(w)
	if w.EventsDenied > 0 {
		why = append([]string{fmt.Sprintf("%d denied", w.EventsDenied)}, why...)
	}
	s := fmt.Sprintf("none of the %d events credited a request, so every permission would read Unused: %s.", w.EventsSeen, strings.Join(why, ", "))
	if w.EventsUndecided > 0 {
		s += " " + decisionHint
	}
	return s
}

// AuditLag says why nothing may be proposed when the audit log of w ends
// more than limit before RBAC was read at readAt, or is empty. A grant
// added after the log's end, or first used after it, has no request in the
// log, so it would read Unused. A window that ends after the read has no
// lag; a limit of zero checks none.
func AuditLag(w rbac.Window, readAt time.Time, limit time.Duration) string {
	lag := readAt.Sub(w.End)
	if limit <= 0 || w.End.IsZero() || lag <= limit {
		return ""
	}
	// the limit is in hours: Go's duration flags take no days
	return fmt.Sprintf("The audit log ends at %s, %s before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag %dh to accept that",
		Stamp(w.End), analyze.Short(lag), lag/time.Hour+1)
}

// FromFile adds the confidence line of RBAC read from a file, after the
// window's: no time it was read at is known, so no lag can be told.
func FromFile(r *Report) {
	line := fmt.Sprintf("RBAC was read from a file, so a permission first used after the log's end (%s) reads Unused.", Stamp(r.Window.End))
	r.Confidence = slices.Insert(r.Confidence, min(1, len(r.Confidence)), line)
}

// Uncredited warns when most requests in the window carry no authorizer
// decision: the permissions they used may read Unused.
func Uncredited(w rbac.Window) string {
	requests := w.EventsCounted + w.EventsDenied + w.EventsUndecided
	if w.EventsCounted == 0 || 2*w.EventsUndecided <= requests {
		return ""
	}
	return fmt.Sprintf("Most requests in the log credited no one: %d of %d events carry no authorizer decision (annotation %s), so the permissions they used may read Unused. %s",
		w.EventsUndecided, requests, audit.DecisionAnnotation, decisionHint)
}

// Unseen names the kinds of request the window has none of.
func Unseen(w rbac.Window) string {
	verbs := w.Unseen()
	if len(verbs) == 0 || w.EventsCounted == 0 {
		return ""
	}
	return "No " + strings.Join(verbs, ", ") + " request was recorded from anyone in the window, so permissions to " + strings.Join(verbs, ", ") +
		" read Unobservable. Unless nobody made one, the audit policy or the delivery of the log leaves them out: every request must be logged at Metadata level."
}

// unboundWarning names the subjects whose requests no binding of the
// snapshot accounts for.
func unboundWarning(subjects []rbac.Subject) string {
	if len(subjects) == 0 {
		return ""
	}
	const shown = 5
	var names []string
	for _, s := range subjects[:min(len(subjects), shown)] {
		names = append(names, s.String())
	}
	if n := len(subjects) - shown; n > 0 {
		names = append(names, fmt.Sprintf("and %d more", n))
	}
	who := "1 subject made allowed requests but no binding in the RBAC snapshot names it or a group it was seen in"
	if len(subjects) > 1 {
		who = fmt.Sprintf("%d subjects made allowed requests but no binding in the RBAC snapshot names them or a group they were seen in", len(subjects))
	}
	return who + ": " + strings.Join(names, ", ") + ". Check that the snapshot is of the cluster the audit log came from."
}

func gapText(g rbac.Gap) string {
	if g.From.IsZero() && g.To.IsZero() {
		return g.Msg
	}
	span := period(g.From, g.To)
	if g.To.IsZero() {
		span = "from " + Stamp(g.From)
	}
	if g.Class != "" {
		span += " (" + strings.TrimPrefix(g.Class, "verb:") + ")"
	}
	return span + ": " + g.Msg
}

// Stamp writes a time for people to read: Dec 16 21:43 UTC.
func Stamp(t time.Time) string {
	if t.IsZero() {
		return "(no events)"
	}
	return t.UTC().Format("Jan 2 15:04 UTC")
}

// period writes from and to as Dec 15 02:21 to 03:11 UTC, naming the day
// of to only when it differs.
func period(from, to time.Time) string {
	if from.IsZero() || to.IsZero() {
		return Stamp(from) + " to " + Stamp(to)
	}
	from, to = from.UTC(), to.UTC()
	end := to.Format("15:04 UTC")
	if from.YearDay() != to.YearDay() || from.Year() != to.Year() {
		end = to.Format("Jan 2 15:04 UTC")
	}
	return from.Format("Jan 2 15:04") + " to " + end
}

// stamp writes a time with its year, for the Markdown report's header.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "(no events)"
	}
	return t.UTC().Format(time.RFC3339)
}

// WriteJSON writes r as indented JSON. It encodes one subject at a time: they
// are nearly all of a large report, and json.Encoder would hold the whole
// document twice, compact and indented.
func WriteJSON(w io.Writer, r Report) error {
	subjects := r.Subjects
	if len(subjects) > 0 {
		r.Subjects = nil
	}
	head, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	var tail []byte
	if len(subjects) > 0 {
		// JSON escapes a newline inside a string, so only the report's own
		// field matches.
		head, tail, _ = bytes.Cut(head, []byte("\n  \"subjects\": null"))
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	before, after := "\n  \"subjects\": [", ""
	for _, s := range subjects {
		b, err := json.MarshalIndent(s, "    ", "  ")
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(bw, "%s\n    %s", before, b); err != nil {
			return err
		}
		before, after = ",", "\n  ]"
	}
	fmt.Fprintf(bw, "%s%s\n", after, tail)
	return bw.Flush()
}

// FormatRule renders a rule as "verbs on resources", for example
// "get,list on pods, deployments.apps [names: a]".
func FormatRule(rule rbacv1.PolicyRule) string {
	var targets []string
	for _, u := range rule.NonResourceURLs {
		targets = append(targets, value(u))
	}
	for _, g := range rule.APIGroups {
		for _, res := range rule.Resources {
			targets = append(targets, qualify(g, res))
		}
	}
	s := values(rule.Verbs) + " on " + strings.Join(targets, ", ")
	if len(rule.ResourceNames) > 0 {
		s += " [names: " + values(rule.ResourceNames) + "]"
	}
	return s
}

// value quotes a value of a rule that would read as several in a list: RBAC
// takes "get,list" for one verb, which no request has.
func value(v string) string {
	if strings.ContainsAny(v, ",; ") {
		return strconv.Quote(v)
	}
	return v
}

func values(list []string) string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = value(v)
	}
	return strings.Join(out, ",")
}

func qualify(group, resource string) string {
	if group == "" {
		return value(resource)
	}
	return value(resource + "." + group)
}

func formatPermission(p rbac.Permission) string {
	return value(p.Verb) + " " + target(p)
}

// target is the resource or the URL of p.
func target(p rbac.Permission) string {
	if p.NonResourceURL != "" {
		return value(p.NonResourceURL)
	}
	return qualify(p.APIGroup, p.Resource)
}

func formatSuggestion(s *rbac.Suggestion) string {
	if s == nil {
		return ""
	}
	var targets []string
	for _, t := range s.Targets {
		targets = append(targets, t.String())
	}
	where := strings.Join(targets, "; ")
	switch s.Action {
	case rbac.RemoveRule:
		return "Remove " + where
	case rbac.NarrowRule:
		var rules []string
		for _, r := range s.Rules {
			rules = append(rules, "`"+FormatRule(r)+"`")
		}
		return "Replace " + where + " with " + strings.Join(rules, " + ")
	}
	return ""
}

// ExceptedText says until when an exception keeps its permissions, who set
// it and why: "Excepted until 2026-12-21 by alice (monthly backup)".
func ExceptedText(e rbac.Exception) string {
	s := "Excepted indefinitely"
	if !e.Until.IsZero() {
		s = "Excepted until " + e.Until.UTC().Format(time.DateOnly)
	}
	if e.CreatedBy != "" {
		s += " by " + e.CreatedBy
	}
	if e.Reason != "" {
		s += " (" + e.Reason + ")"
	}
	return s
}

// formatAction says the safe thing to do about a risk row. The permissions of
// a wildcard row are partly in use, so there only the dangers go, and what the
// log cannot show of the wildcard has to be ruled out first.
func formatAction(r rbac.RiskRow, wildcard bool) string {
	var targets []string
	for _, t := range r.Targets {
		targets = append(targets, t.String())
	}
	where, check := strings.Join(targets, "; "), ""
	if r.Why != "" {
		check = " First rule out uses the log cannot show: " + firstReasons(r.Why)
	}
	switch {
	case r.Action == rbac.RemoveSubject:
		return "Take the subject out of " + r.Binding.String() + ", or delete the binding if it has no other subject."
	case r.Action == rbac.EditRole && wildcard:
		return "Replace the wildcard in " + where + " with what the subject uses, leaving these dangers out. No other subject needs the wildcard there." + check
	case r.Action == rbac.EditRole:
		return "Drop these permissions from " + where + ". No other subject needs them there."
	case r.Action == rbac.SeparateRole && wildcard:
		return "Give the subject its own role with what it uses, leaving these dangers out. " + r.Role.String() + " stays as it is: others need it, or an edit would not last." + check
	case r.Action == rbac.SeparateRole:
		return "Give the subject its own role without these permissions. " + r.Role.String() + " stays as it is: others need it, or an edit would not last."
	}
	return ""
}

// firstReasons keeps the first two of a wildcard's many reasons.
func firstReasons(why string) string {
	reasons := strings.Split(why, "; ")
	if len(reasons) <= 2 {
		return why + "."
	}
	return fmt.Sprintf("%s; and %d more in the JSON report.", strings.Join(reasons[:2], "; "), len(reasons)-2)
}

func writeRisks(b *strings.Builder, r Report) {
	window := fmt.Sprintf("from %s (%s)", period(r.Window.Start, r.Window.End), analyze.Short(r.Window.End.Sub(r.Window.Start)))
	b.WriteString("## Dangerous permissions\n\n")
	for i, l := range []struct {
		title, intro, last string
		rows               []rbac.RiskRow
	}{
		{"Remove first", "Never used " + window + ".", "Safe action", r.Risks.Remove},
		{"Narrow first", "Wildcards that reach dangers never used through them " + window + ".", "Safe action", r.Risks.Narrow},
		{"Review by hand", "Whether these were used " + window + " is unknown, or everyone holds them.", "Why", r.Risks.Review},
	} {
		fmt.Fprintf(b, "### %s\n\n", l.title)
		if len(l.rows) == 0 {
			b.WriteString("None.\n\n")
			continue
		}
		fmt.Fprintf(b, "%s\n\n| Level | Subject | Grant | Permissions | Danger | %s |\n|---|---|---|---|---|---|\n", l.intro, l.last)
		for _, row := range l.rows {
			subject := row.Subject.String()
			if row.Everyone {
				subject += " (everyone)"
			}
			var permissions []string
			for _, p := range row.Permissions {
				permissions = append(permissions, formatPermission(p))
			}
			last := firstReasons(row.Why)
			if row.Action != 0 {
				last = formatAction(row, i == 1)
			}
			fmt.Fprintf(b, "| %s | %s | %s | `%s` | %s | %s |\n", row.Level, cell(subject),
				cell(fmt.Sprintf("%s → %s rule %d", row.Binding, row.Role, row.RuleIndex)), cell(strings.Join(permissions, ", ")),
				strings.Join(row.IDs, ", "), cell(last))
		}
		b.WriteString("\n")
	}
	named := map[string]bool{}
	for _, row := range slices.Concat(r.Risks.Remove, r.Risks.Narrow, r.Risks.Review) {
		for _, id := range row.IDs {
			named[id] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(named)) {
		fmt.Fprintf(b, "- **%s**: %s\n", id, r.Risks.Catalogue[id])
	}
	if len(named) > 0 {
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "Left out: %s of the %s hidden by default, %s that Kubernetes manages, %s that an exception keeps. ",
		count(r.Risks.Hidden, "row", "rows"), count(r.ExcludedSubjects, "control-plane subject", "control-plane subjects"),
		count(r.Risks.Managed, "row", "rows"), count(r.Risks.Excepted, "row", "rows"))
	b.WriteString("These lists cover ways to become another identity, read credentials, run code and reach the host. They do not cover deleting things, nor custom resources that run code, such as an Argo CD Application.\n\n")
}

func cell(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ") }

func WriteMarkdown(w io.Writer, r Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# KubeRBACGuard report: %s\n\n", r.Cluster)
	fmt.Fprintf(&b, "Generated %s.\n\n", stamp(r.GeneratedAt))
	b.WriteString("| Window | Events seen | Counted | Denied | Ignored | Sources |\n|---|---|---|---|---|---|\n")
	fmt.Fprintf(&b, "| %s to %s | %d | %d | %d | %d | %s |\n\n", stamp(r.Window.Start), stamp(r.Window.End),
		r.Window.EventsSeen, r.Window.EventsCounted, r.Window.EventsDenied, ignored(r.Window), cell(strings.Join(r.Window.Sources, ", ")))
	if why := Ignored(r.Window); len(why) > 0 {
		fmt.Fprintf(&b, "Ignored events: %s.\n\n", strings.Join(why, ", "))
	}
	if idle := time.Duration(r.IdleSeconds) * time.Second; idle > 0 {
		short := ""
		if covered, _, _ := r.Window.Coverage(); covered < idle {
			short = " The log covers less than that, " + analyze.Short(covered) + ", so nothing reads Unused."
		}
		fmt.Fprintf(&b, "Idle threshold: %s.%s\n\n", analyze.Short(idle), short)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "> **Warning:** %s\n\n", w)
	}
	b.WriteString("## Confidence\n\n")
	for _, c := range r.Confidence {
		fmt.Fprintf(&b, "- %s\n", c)
	}
	excepted := ""
	if r.Summary.Excepted > 0 {
		excepted = fmt.Sprintf(", %d excepted", r.Summary.Excepted)
	}
	fmt.Fprintf(&b, "\n%d grants: %d used, %d unused, %d unobservable, %d redundant%s. %s hidden.\n\n",
		r.Summary.Grants, r.Summary.Used, r.Summary.Unused, r.Summary.Unobservable, r.Summary.Redundant, excepted,
		count(r.ExcludedSubjects, "control-plane subject", "control-plane subjects"))

	writeRisks(&b, r)

	b.WriteString("## Removable bindings\n\n")
	switch {
	case len(r.RemovableBindings) == 0 && len(r.Exceptions) > 0:
		b.WriteString("None: every binding was used, is unobservable or is excepted.\n\n")
	case len(r.RemovableBindings) == 0:
		b.WriteString("None: every binding was used or is unobservable.\n\n")
	default:
		b.WriteString("Every grant below was unused in the window.\n\n| Binding | Role | Action |\n|---|---|---|\n")
		for _, rm := range r.RemovableBindings {
			var subjects []string
			for _, s := range rm.Subjects {
				subjects = append(subjects, s.String())
			}
			action := "Remove subjects " + strings.Join(subjects, ", ")
			if rm.WholeBinding {
				action = "Delete the binding (subjects: " + strings.Join(subjects, ", ") + ")"
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(rm.Binding.String()), cell(rm.Role.String()), cell(action))
		}
		b.WriteString("\n")
	}
	if r.ManagedBindings > 0 {
		fmt.Fprintf(&b, "Left out: %s that Kubernetes manages. Kubernetes relies on them, and restores those annotated rbac.authorization.kubernetes.io/autoupdate=true on restart.\n\n",
			count(r.ManagedBindings, "built-in binding", "built-in bindings"))
	}

	if len(r.DanglingBindings) > 0 {
		b.WriteString("## Bindings to missing roles\n\n")
		b.WriteString("These bindings name a role that does not exist, so they grant nothing now. Whoever creates a role of that name grants it to their subjects at once. Delete each one unless its role is on the way.\n\n")
		b.WriteString("| Binding | Missing role | Subjects |\n|---|---|---|\n")
		for _, d := range r.DanglingBindings {
			subjects := []string{}
			for _, s := range d.Subjects {
				subjects = append(subjects, s.String())
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(d.Binding.String()), cell(d.Role.String()), cell(cmp.Or(strings.Join(subjects, ", "), "none")))
		}
		b.WriteString("\n")
	}

	exceptions := map[string]rbac.Exception{}
	if len(r.Exceptions) > 0 {
		b.WriteString("## Exceptions\n\n| Subject | Binding → Role | Scope | Excepted | By | Created |\n|---|---|---|---|---|---|\n")
		for _, e := range r.Exceptions {
			exceptions[e.ID] = e
			grant := "every binding"
			if !e.Scope.IsSubject() {
				grant = e.Binding.String() + " → " + e.Role.String()
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cell(e.Subject.String()), cell(grant),
				cell(e.Scope.String()), cell(ExceptedText(e)), cell(e.CreatedBy), e.CreatedAt.UTC().Format(time.DateOnly))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Grants by subject\n\n")
	for _, s := range r.Subjects {
		fmt.Fprintf(&b, "### %s\n\n", s.Subject)
		for _, br := range s.Bindings {
			fmt.Fprintf(&b, "#### %s → %s\n\n", br.Binding, br.Role)
			b.WriteString("| # | Rule | Verdict | Requests | Observed verbs | Suggestion |\n|---|---|---|---|---|---|\n")
			var details []string
			for _, rr := range br.Rules {
				fmt.Fprintf(&b, "| %d | `%s` | %s | %d | %s | %s |\n", rr.RuleIndex, cell(FormatRule(rr.Rule)), rr.Verdict,
					rr.MatchedCount, cell(strings.Join(rr.ObservedVerbs, ", ")), cell(formatSuggestion(rr.Suggestion)))
				var unused []string
				var kept []string // exception IDs, in order of first use
				keptBy := map[string][]string{}
				for _, p := range rr.Permissions {
					switch p.Verdict {
					case rbac.Unused:
						unused = append(unused, formatPermission(p))
					case rbac.Excepted:
						if _, seen := keptBy[p.Exception]; !seen {
							kept = append(kept, p.Exception)
						}
						keptBy[p.Exception] = append(keptBy[p.Exception], formatPermission(p))
					}
				}
				if (rr.Verdict == rbac.Used || rr.Verdict == rbac.Excepted) && len(unused) > 0 {
					details = append(details, fmt.Sprintf("Rule %d unused permissions: %s.", rr.RuleIndex, strings.Join(unused, ", ")))
				}
				for _, id := range kept {
					details = append(details, fmt.Sprintf("Rule %d, %s: %s.", rr.RuleIndex, strings.Join(keptBy[id], ", "), ExceptedText(exceptions[id])))
				}
				if rr.Reason != "" {
					details = append(details, fmt.Sprintf("Rule %d is unobservable: %s.", rr.RuleIndex, rr.Reason))
				}
				if rr.Note != "" {
					details = append(details, fmt.Sprintf("Rule %d: %s.", rr.RuleIndex, rr.Note))
				}
				if rr.Suggestion != nil && rr.Suggestion.Note != "" {
					details = append(details, fmt.Sprintf("Rule %d: %s.", rr.RuleIndex, rr.Suggestion.Note))
				}
			}
			b.WriteString("\n")
			for _, d := range details {
				fmt.Fprintf(&b, "- %s\n", d)
			}
			if len(details) > 0 {
				b.WriteString("\n")
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

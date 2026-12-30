package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/risk"
)

// The results of a Check.
const (
	CheckPasses  = "pass"
	CheckFails   = "fail"
	CheckUnknown = "unknown" // the window cannot vouch
)

// Check says what a change of the RBAC does to the requests that were
// recorded, and whether that fails it.
type Check struct {
	Cluster     string      `json:"cluster"`
	GeneratedAt time.Time   `json:"generatedAt"`
	Window      rbac.Window `json:"window"`
	IdleSeconds int64       `json:"idleSeconds,omitempty"`
	Result      string      `json:"result"`
	// Reasons say why the result is fail or unknown.
	Reasons []string `json:"reasons"`
	// FailOn is the level from which a new dangerous permission fails the
	// check. Without one, none does.
	FailOn rbac.RiskLevel `json:"failOn,omitzero"`
	Strict bool           `json:"strict"`
	// Changes are the objects that grant something else after the change.
	Changes  []rbac.ObjectChange    `json:"changes"`
	Replayed analyze.Replayed       `json:"replayed"`
	Refused  []analyze.Refusal      `json:"refused"`
	Grants   []analyze.NewGrant     `json:"newGrants"`
	Losses   []analyze.Loss         `json:"losses"`
	Unused   int                    `json:"unused"`
	Notes    []analyze.SubjectNote  `json:"notes"`
	Dangling []rbac.DanglingBinding `json:"danglingBindings"`
	// Catalogue says what each ID of Grants gives.
	Catalogue  map[string]string `json:"catalogue"`
	Confidence []string          `json:"confidence"`
}

// CheckRules say what fails a check, beside a request it would refuse.
type CheckRules struct {
	FailOn rbac.RiskLevel // none if zero
	Strict bool
}

// BuildCheck decides whether c passes. fromFile tells that the RBAC before the
// change was read from a file.
func BuildCheck(c analyze.Change, rules CheckRules, fromFile bool, generatedAt time.Time) Check {
	r := Check{ // with no list null in JSON
		Cluster: c.Window.Cluster, GeneratedAt: generatedAt.UTC(), Window: c.Window, IdleSeconds: int64(c.Idle / time.Second),
		Result: CheckPasses, Reasons: append([]string{}, c.Held...), FailOn: rules.FailOn, Strict: rules.Strict,
		Changes: append([]rbac.ObjectChange{}, c.Objects...), Replayed: c.Replayed, Refused: append([]analyze.Refusal{}, c.Refused...),
		Grants: append([]analyze.NewGrant{}, c.Grants...), Losses: append([]analyze.Loss{}, c.Losses...), Unused: c.Unused, Notes: append([]analyze.SubjectNote{}, c.Notes...),
		Dangling: append([]rbac.DanglingBinding{}, c.Dangling...), Catalogue: map[string]string{},
	}
	if len(c.Held) > 0 {
		r.Result = CheckUnknown
	} else if r.Reasons = append(r.Reasons, failures(c, rules)...); len(r.Reasons) > 0 {
		r.Result = CheckFails
	}
	for _, g := range r.Grants {
		for _, id := range g.IDs {
			r.Catalogue[id] = risk.Why(id)
		}
	}
	r.Confidence = checkConfidence(c.Window, c.Workloads, fromFile)
	return r
}

func failures(c analyze.Change, rules CheckRules) []string {
	var out []string
	add := func(n int64, one, many string) {
		if n > 0 {
			out = append(out, count(n, one, many))
		}
	}
	var refused, unsure int64
	kinds, unsureKinds := 0, 0
	for _, r := range c.Refused {
		if r.Unsure == "" {
			refused, kinds = refused+r.Count, kinds+1
		} else {
			unsure, unsureKinds = unsure+r.Count, unsureKinds+1
		}
	}
	add(refused, "recorded request would be refused", "recorded requests would be refused, for "+count(kinds, "permission", "permissions"))
	add(unsure, "recorded request may be refused: the log does not tell", "recorded requests may be refused, for "+count(unsureKinds, "permission", "permissions")+": the log does not tell which")
	if rules.FailOn > 0 {
		n := 0
		for _, g := range c.Grants {
			if g.Level >= rules.FailOn {
				n++
			}
		}
		at := fmt.Sprintf("%s or worse", rules.FailOn)
		if rules.FailOn == rbac.Critical {
			at = rules.FailOn.String()
		}
		add(int64(n), "new grant is "+at, "new grants are "+at)
	}
	if rules.Strict {
		grants := map[string]bool{}
		for _, l := range c.Losses {
			grants[l.Subject.String()+" "+formatGrant(l.GrantRef)] = true
		}
		add(int64(len(grants)), "grant loses permissions of which the log cannot say that nobody needs them", "grants lose permissions of which the log cannot say that nobody needs them")
		add(int64(len(broken(c.Objects, c.Dangling))), "binding would not apply, or would grant nothing", "bindings would not apply, or would grant nothing")
	}
	return out
}

// broken lists the bindings that the API server would not take, and those that
// name a missing role, each with what is wrong.
func broken(changes []rbac.ObjectChange, dangling []rbac.DanglingBinding) [][]string {
	var out [][]string
	for _, c := range changes {
		if c.Rebound {
			out = append(out, []string{c.String(), "It names another role than today. The API server refuses that update: the binding has to be deleted and created again."})
		}
	}
	for _, d := range dangling {
		out = append(out, []string{d.Binding.String(), "It names " + d.Role.String() + ", which neither the cluster nor the change has, so it grants nothing."})
	}
	return out
}

func checkConfidence(w rbac.Window, workloads rbac.Workloads, fromFile bool) []string {
	first := fmt.Sprintf("Requests were recorded from %s (%s). One made less often than that, such as by %s, may not be among them, and this check says nothing about it.",
		period(w.Start, w.End), analyze.Short(w.End.Sub(w.Start)), rareUse(workloads))
	if !w.ObservedFrom.IsZero() {
		first = fmt.Sprintf("Only what was requested in the last %s before the window's end was replayed, from %s; the collector observed from %s. This check says nothing about anything else. Request counts include earlier requests of the same kind.",
			analyze.Short(w.End.Sub(w.Start)), period(w.Start, w.End), Stamp(w.ObservedFrom))
	}
	out := []string{
		first + uncovered(w),
		"Only requests in the API server audit log count. The audit policy must log every request at Metadata level; anything it skips was not replayed.",
	}
	if fromFile {
		out = append(out, "Today's RBAC was read from a file: what changed in the cluster since it was written is not in it.")
	}
	if s := analyze.Unlisted(workloads); s != "" {
		out = append(out, s)
	}
	if s := unseenWarning(w); s != "" {
		out = append(out, s)
	}
	return append(out, DataLoss(w)...)
}

// section is a table of one kind of finding.
type section struct {
	title, intro string
	head         []string
	rows         [][]string
	notes        []string
}

// maxRows keeps the output under the 65,536 characters GitHub takes for a
// comment.
const maxRows = 50

// maxNotes are how many subjects have their note in the text.
const maxNotes = 5

// lead is the first line of c, and what it did.
func (c Check) lead() (result string, reasons []string, facts []string) {
	switch c.Result {
	case CheckUnknown:
		return "No answer", c.Reasons, nil
	case CheckFails:
		result = "Fails"
	default:
		result = "Passes"
	}
	if len(c.Refused) == 0 {
		reasons = append(reasons, "No recorded request would be refused")
	}
	reasons = append(reasons, c.Reasons...)

	facts = append(facts, fmt.Sprintf("Replayed %s of %s, recorded from %s (%s).", count(c.Replayed.Requests, "request", "requests"),
		count(c.Replayed.Subjects, "subject", "subjects"), period(c.Window.Start, c.Window.End), analyze.Short(c.Window.End.Sub(c.Window.Start))))
	if len(c.Changes) == 0 {
		facts = append(facts, "The change grants and takes away nothing: every object is as in the cluster.")
	} else {
		var list []string
		for _, o := range c.Changes {
			list = append(list, o.String()+" "+o.Change)
		}
		facts = append(facts, count(len(list), "object differs", "objects differ")+" from the cluster's: "+some(list)+".")
	}
	if c.Unused > 0 {
		facts = append(facts, fmt.Sprintf("The change also takes away %s: no recorded request used %s.",
			count(c.Unused, "permission that reads Unused", "permissions that read Unused"), map[bool]string{true: "it", false: "them"}[c.Unused == 1]))
	}
	for _, n := range c.Notes[:min(len(c.Notes), maxNotes)] {
		facts = append(facts, "Of "+n.Subject.String()+": "+n.Note+".")
	}
	if n := len(c.Notes) - maxNotes; n > 0 {
		facts = append(facts, fmt.Sprintf("And %s more in the JSON output.", count(n, "such subject", "such subjects")))
	}
	var left []string
	if n := c.Replayed.Unmatched; n > 0 {
		left = append(left, count(n, "kind", "kinds")+" of request that nothing in today's RBAC allows, because it changed since or another authorizer allows it")
	}
	if n := c.Replayed.Unchecked; n > 0 {
		left = append(left, count(n, "kind", "kinds")+" of request from system:masters, for which the API server asks no RBAC")
	}
	if len(left) > 0 {
		facts = append(facts, "Left out: "+strings.Join(left, "; ")+".")
	}
	return result, reasons, facts
}

func (c Check) sections() []section {
	refused := section{title: "Recorded requests it would refuse", head: []string{"Subject", "Request", "Where", "Requests", "Last seen", "Allowed today by"}}
	for _, r := range c.Refused {
		n := fmt.Sprint(r.Count)
		if r.Unsure != "" {
			n = "up to " + n + ": " + r.Unsure
		}
		refused.rows = append(refused.rows, []string{r.Subject.String(), formatAccess(r.Access), where(r), n, Stamp(r.LastSeen), formatGrants(r.Through)})
	}

	dangers := section{title: "New dangerous permissions", intro: "The subject does not hold these today.", head: []string{"Level", "Subject", "Grant", "Permissions", "Danger"}}
	for _, g := range c.Grants {
		subject := g.Subject.String()
		if g.Everyone {
			subject += " (everyone)"
		}
		dangers.rows = append(dangers.rows, []string{g.Level.String(), subject, formatGrant(g.GrantRef), formatAccesses(g.Permissions), strings.Join(g.IDs, ", ")})
	}
	for _, id := range slices.Sorted(maps.Keys(c.Catalogue)) {
		dangers.notes = append(dangers.notes, id+": "+c.Catalogue[id])
	}

	losses := section{title: "Taken away, and the log cannot say that nobody needs it", head: []string{"Subject", "Grant", "Permissions", "Why"}}
	for _, l := range c.Losses {
		losses.rows = append(losses.rows, []string{l.Subject.String(), formatGrant(l.GrantRef), formatAccesses(l.Permissions), l.Reason})
	}

	bindings := section{title: "Bindings that would not apply, or would grant nothing", head: []string{"Binding", "Why"}, rows: broken(c.Changes, c.Dangling)}
	return slices.DeleteFunc([]section{refused, dangers, losses, bindings}, func(s section) bool { return len(s.rows) == 0 })
}

// where names the namespaces and the objects of the requests of r.
func where(r analyze.Refusal) string {
	var parts []string
	for _, ns := range r.Namespaces {
		if ns == "" {
			ns = "cluster-wide"
		}
		parts = append(parts, ns)
	}
	s := some(parts)
	if len(r.Names) > 0 {
		s += " (names: " + some(r.Names) + ")"
	}
	return s
}

func formatAccess(a analyze.Access) string {
	return formatPermission(rbac.Permission{Verb: a.Verb, APIGroup: a.APIGroup, Resource: a.Resource, NonResourceURL: a.NonResourceURL})
}

func formatAccesses(list []analyze.Access) string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = formatAccess(a)
	}
	return strings.Join(out, ", ")
}

func formatGrant(g rbac.GrantRef) string {
	return fmt.Sprintf("%s → %s rule %d", g.Binding, g.Role, g.RuleIndex)
}

func formatGrants(list []rbac.GrantRef) string {
	out := make([]string, len(list))
	for i, g := range list {
		out[i] = formatGrant(g)
	}
	return some(out)
}

func WriteCheckJSON(w io.Writer, c Check) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(c)
}

// WriteCheckMarkdown writes c for a comment on a pull request.
func WriteCheckMarkdown(w io.Writer, c Check) error {
	var b strings.Builder
	result, reasons, facts := c.lead()
	fmt.Fprintf(&b, "## RBAC check: %s\n\n**%s.** %s.\n\n", c.Cluster, result, strings.Join(reasons, ". "))
	if len(facts) > 0 {
		fmt.Fprintf(&b, "%s\n\n", strings.Join(facts, "\n"))
	}
	for _, s := range c.sections() {
		fmt.Fprintf(&b, "### %s\n\n", s.title)
		if s.intro != "" {
			fmt.Fprintf(&b, "%s\n\n", s.intro)
		}
		fmt.Fprintf(&b, "| %s |\n|%s\n", strings.Join(s.head, " | "), strings.Repeat("---|", len(s.head)))
		for _, row := range s.rows[:min(len(s.rows), maxRows)] {
			for i, v := range row {
				if h := s.head[i]; h == "Request" || h == "Permissions" {
					v = "`" + v + "`"
				}
				fmt.Fprintf(&b, "| %s ", cell(v))
			}
			b.WriteString("|\n")
		}
		b.WriteString("\n")
		if n := s.more(); n != "" {
			fmt.Fprintf(&b, "%s\n\n", n)
		}
		for i, n := range s.notes {
			fmt.Fprintf(&b, "- %s\n%s", n, map[bool]string{true: "\n"}[i == len(s.notes)-1])
		}
	}
	b.WriteString("### What this rests on\n\n")
	for _, l := range c.Confidence {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (s section) more() string {
	if n := len(s.rows) - maxRows; n > 0 {
		return fmt.Sprintf("And %d more in the JSON output.", n)
	}
	return ""
}

// WriteCheckText writes c for a terminal or a build log.
func WriteCheckText(w io.Writer, c Check) error {
	var b strings.Builder
	result, reasons, facts := c.lead()
	fmt.Fprintf(&b, "RBAC check of cluster %s: %s\n", c.Cluster, strings.ToUpper(result))
	for _, r := range reasons {
		fmt.Fprintf(&b, "  %s.\n", r)
	}
	if len(facts) > 0 {
		fmt.Fprintf(&b, "\n%s\n", strings.Join(facts, "\n"))
	}
	for _, s := range c.sections() {
		fmt.Fprintf(&b, "\n%s\n", s.title)
		lead := min(2, len(s.head)-1)
		for _, row := range s.rows[:min(len(s.rows), maxRows)] {
			fmt.Fprintf(&b, "\n  %s\n", strings.Join(row[:lead], "  "))
			for i, v := range row[lead:] {
				fmt.Fprintf(&b, "    %s: %s\n", s.head[i+lead], v)
			}
		}
		if n := s.more(); n != "" {
			fmt.Fprintf(&b, "\n  %s\n", n)
		}
		for i, n := range s.notes {
			fmt.Fprintf(&b, "%s  %s\n", map[bool]string{true: "\n"}[i == 0], n)
		}
	}
	b.WriteString("\nWhat this rests on\n\n")
	for _, l := range c.Confidence {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

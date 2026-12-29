package mcpserver

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

func (s *server) listClusters(ctx context.Context, in pageArgs) (any, string, error) {
	p, err := in.pager(defaultLimit, maxLimit)
	if err != nil {
		return nil, "", err
	}
	all, err := s.Source.Clusters(ctx)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Page
		Clusters []Cluster `json:"clusters"`
	}{Clusters: []Cluster{}}
	held := 0
	for _, c := range all {
		if len(c.Held) > 0 {
			held++
		}
		if p.take(func() any { return c }) {
			out.Clusters = append(out.Clusters, c)
		}
	}
	out.Page = p.Page
	return out, fmt.Sprintf("Clusters %s, %d of them held or without a report.", p, held), nil
}

// Summary is one cluster's report in counts.
type Summary struct {
	Head
	// Unavailable says why there is no report. Nothing else is set then.
	Unavailable string `json:"unavailable,omitempty"`
	Grants      Counts `json:"grants,omitempty"`
	// Removal is left out under a hold.
	Removal *Removal `json:"removalCandidates,omitempty"`
	// Dangerous counts the grants per list of the dangerous tool and level.
	// Under a hold it has no list that proposes something.
	Dangerous        map[string]map[rbac.RiskLevel]int `json:"dangerous,omitempty"`
	DanglingBindings int                               `json:"danglingBindings,omitempty"`
	Exceptions       int                               `json:"exceptions,omitempty"`
	HiddenSubjects   int                               `json:"hiddenSubjects,omitempty"`
	ManagedBindings  int                               `json:"managedBindings,omitempty"`
	Confidence       []string                          `json:"confidence,omitempty"`
}

// Removal counts what could go: grants that were never used, grants to narrow
// and bindings, of which it names the first.
type Removal struct {
	UnusedGrants      int                `json:"unusedGrants"`
	NarrowableGrants  int                `json:"narrowableGrants"`
	RemovableBindings int                `json:"removableBindings"`
	FirstBindings     []RemovableBinding `json:"firstBindings"`
}

// RemovableBinding is a binding that nobody uses, or that some of its
// subjects do not.
type RemovableBinding struct {
	Binding rbac.ObjectRef `json:"binding"`
	Role    rbac.ObjectRef `json:"role"`
	// WholeBinding is set when no subject uses it. Otherwise only the
	// subjects counted here can leave it.
	WholeBinding  bool     `json:"wholeBinding"`
	Subjects      int      `json:"subjects"`
	FirstSubjects []string `json:"firstSubjects"`
}

func removal(r report.Report) *Removal {
	const bindings, subjects = 20, 5
	out := &Removal{UnusedGrants: r.Summary.Unused, RemovableBindings: len(r.RemovableBindings), FirstBindings: []RemovableBinding{}}
	for _, sr := range r.Subjects {
		for _, b := range sr.Bindings {
			for _, rule := range b.Rules {
				if rule.Suggestion != nil && rule.Suggestion.Action == rbac.NarrowRule {
					out.NarrowableGrants++
				}
			}
		}
	}
	for _, b := range r.RemovableBindings[:min(len(r.RemovableBindings), bindings)] {
		rb := RemovableBinding{Binding: b.Binding, Role: b.Role, WholeBinding: b.WholeBinding, Subjects: len(b.Subjects)}
		for _, who := range b.Subjects[:min(len(b.Subjects), subjects)] {
			rb.FirstSubjects = append(rb.FirstSubjects, who.String())
		}
		out.FirstBindings = append(out.FirstBindings, rb)
	}
	return out
}

type summaryArgs struct {
	clusterArg
	pageArgs
}

func (s *server) summary(ctx context.Context, in summaryArgs) (any, string, error) {
	p, err := in.pager(defaultClusters, maxClusters)
	if err != nil {
		return nil, "", err
	}
	var names []string
	if in.Cluster == "" && s.Cluster == "" {
		names, err = s.names(ctx)
	} else {
		var name string
		name, err = s.cluster(ctx, in.Cluster)
		names = []string{name}
	}
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Page
		Clusters []Summary `json:"clusters"`
	}{Clusters: []Summary{}}
	var text []string
	for _, name := range names {
		var c Summary
		var words string
		if p.take(func() any { c, words = s.summarize(ctx, name); return c }) {
			out.Clusters, text = append(out.Clusters, c), append(text, words)
		}
	}
	out.Page = p.Page
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	return out, fmt.Sprintf("Clusters %s.\n%s", p, strings.Join(text, "\n")), nil
}

func (s *server) summarize(ctx context.Context, cluster string) (Summary, string) {
	a, err := s.Source.Analysis(ctx, cluster)
	if err != nil {
		s.Logf("mcp: summary of cluster %q: %v", cluster, err)
		why := s.Public(err)
		return Summary{Head: Head{Cluster: cluster}, Unavailable: why}, fmt.Sprintf("Cluster %q has no report: %s", cluster, why)
	}
	r, held := a.Report, len(a.Result.Held) > 0
	out := Summary{Head: head(a), Grants: newCounts(held), DanglingBindings: len(r.DanglingBindings), Exceptions: len(r.Exceptions),
		HiddenSubjects: r.ExcludedSubjects, ManagedBindings: r.ManagedBindings, Confidence: r.Confidence}
	for _, sr := range r.Subjects {
		grants, _ := tally(sr, held)
		for v, n := range grants {
			out.Grants[v] += n
		}
	}
	out.Dangerous = map[string]map[rbac.RiskLevel]int{}
	for _, l := range dangerLists {
		if !held || !l.proposes {
			out.Dangerous[l.name] = map[rbac.RiskLevel]int{}
		}
	}
	for _, d := range dangers(r) {
		if levels := out.Dangerous[d.List]; levels != nil {
			levels[d.Level]++
		}
	}
	text := out.text() + fmt.Sprintf("Grants: %s.", out.Grants)
	if !held {
		out.Removal = removal(r)
		text += fmt.Sprintf(" Removal candidates: unused grants %d, grants to narrow %d, bindings %d.",
			out.Removal.UnusedGrants, out.Removal.NarrowableGrants, out.Removal.RemovableBindings)
		if levels := out.Dangerous["remove"]; len(levels) > 0 {
			text += " Dangerous and never used: " + levelCounts(levels) + "."
		}
	}
	return out, text
}

func levelCounts(levels map[rbac.RiskLevel]int) string {
	var out []string
	for _, l := range slices.Backward(slices.Sorted(maps.Keys(levels))) {
		out = append(out, fmt.Sprintf("%d %s", levels[l], l))
	}
	return strings.Join(out, ", ")
}

type findArgs struct {
	clusterArg
	Query   string `json:"query,omitempty" jsonschema:"part of a subject such as demo/app or ServiceAccount:demo; upper and lower case are the same; empty for all"`
	Verdict string `json:"verdict,omitempty" jsonschema:"only subjects with a grant or permission of this verdict: Used, Unused, Unobservable, Redundant or Excepted"`
	pageArgs
}

// SubjectSummary is a subject's grants and permissions in counts.
type SubjectSummary struct {
	Subject string `json:"subject"`
	// System is set for a control-plane identity.
	System      bool   `json:"system,omitempty"`
	Bindings    int    `json:"bindings"`
	Grants      Counts `json:"grants"`
	Permissions Counts `json:"permissions"`
}

func (s *server) findSubject(ctx context.Context, in findArgs) (any, string, error) {
	p, err := in.pager(defaultLimit, maxLimit)
	if err != nil {
		return nil, "", err
	}
	want, err := verdict(in.Verdict)
	if err != nil {
		return nil, "", err
	}
	a, err := s.analysis(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Head
		HiddenSubjects int `json:"hiddenSubjects"`
		Page
		Subjects []SubjectSummary `json:"subjects"`
	}{Head: head(a), HiddenSubjects: a.Report.ExcludedSubjects, Subjects: []SubjectSummary{}}
	for _, sr := range a.Report.Subjects {
		if !matches(sr.Subject, in.Query) {
			continue
		}
		grants, permissions := tally(sr, len(out.Held) > 0)
		if want != 0 && grants[want]+permissions[want] == 0 {
			continue
		}
		row := SubjectSummary{Subject: sr.Subject.String(), System: sr.System, Bindings: len(sr.Bindings), Grants: grants, Permissions: permissions}
		if p.take(func() any { return row }) {
			out.Subjects = append(out.Subjects, row)
		}
	}
	out.Page = p.Page
	text := out.text() + fmt.Sprintf("Subjects %s.", p)
	if out.HiddenSubjects > 0 {
		text += fmt.Sprintf(" %d control-plane identities are hidden.", out.HiddenSubjects)
	}
	return out, text, nil
}

func matches(who rbac.Subject, query string) bool {
	return strings.Contains(strings.ToLower(who.String()), strings.ToLower(strings.TrimSpace(query)))
}

// verdict reads a verdict to filter by, none when name is empty.
func verdict(name string) (v rbac.Verdict, err error) {
	if name != "" && v.UnmarshalText([]byte(name)) != nil {
		err = fmt.Errorf("verdict %q is not Used, Unused, Unobservable, Redundant or Excepted", name)
	}
	return v, err
}

func (s *server) analysis(ctx context.Context, cluster string) (Analysis, error) {
	name, err := s.cluster(ctx, cluster)
	if err != nil {
		return Analysis{}, err
	}
	return s.Source.Analysis(ctx, name)
}

type explainArgs struct {
	clusterArg
	Subject string `json:"subject" jsonschema:"as find_subject writes it: ServiceAccount:<namespace>/<name>, User:<name> or Group:<name>"`
	Verdict string `json:"verdict,omitempty" jsonschema:"only permissions of this verdict: Used, Unused, Unobservable, Redundant or Excepted"`
	pageArgs
}

// GrantDetail is one rule that one binding gives the subject, as the report
// has it, with the permissions of it that are on the page.
type GrantDetail struct {
	Binding rbac.ObjectRef `json:"binding"`
	Role    rbac.ObjectRef `json:"role"`
	Managed report.Managed `json:"managed,omitzero"`
	report.RuleReport
	// PermissionCount is how many permissions the whole rule has.
	PermissionCount int `json:"permissionCount"`
	// Observed are the requests the rule allowed, and when each was last seen.
	Observed []rbac.Observed `json:"observed,omitempty"`
	// ObservedEarlier are those before an idle threshold. They do not make a
	// permission Used.
	ObservedEarlier []rbac.Observed `json:"observedEarlier,omitempty"`
}

func (s *server) explainSubject(ctx context.Context, in explainArgs) (any, string, error) {
	p, err := in.pager(defaultLimit, maxLimit)
	if err != nil {
		return nil, "", err
	}
	want, err := verdict(in.Verdict)
	if err != nil {
		return nil, "", err
	}
	a, err := s.analysis(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	sr, err := subject(a, in.Subject)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Head
		Subject           string `json:"subject"`
		System            bool   `json:"system,omitempty"`
		GrantCounts       Counts `json:"grantCounts"`
		PermissionCounts  Counts `json:"permissionCounts"`
		AlsoBoundAs       string `json:"alsoBoundAs,omitempty"`
		AlsoThroughGroups string `json:"alsoThroughGroups,omitempty"`
		Page
		Grants []GrantDetail `json:"grants"`
	}{Head: head(a), Subject: sr.Subject.String(), System: sr.System, AlsoThroughGroups: throughGroups(a.Report, sr.Subject), Grants: []GrantDetail{}}
	if other := otherSpelling(a.Report, sr.Subject); other != "" {
		out.AlsoBoundAs = fmt.Sprintf("Other bindings name the same identity as %q. What they grant is not here: explain that subject too.", other)
	}
	out.GrantCounts, out.PermissionCounts = tally(sr, len(out.Held) > 0)
	now, before := observed(a.Result.Findings, sr.Subject), observed(a.Earlier, sr.Subject)
	for _, b := range sr.Bindings {
		for _, r := range b.Rules {
			ref := rbac.GrantRef{Binding: b.Binding, Role: b.Role, RuleIndex: r.RuleIndex}
			g := GrantDetail{Binding: b.Binding, Role: b.Role, Managed: b.Managed, RuleReport: r,
				PermissionCount: len(r.Permissions), Observed: now[ref], ObservedEarlier: before[ref]}
			g.Permissions = []rbac.Permission{}
			// a rule without a verb has no permission, and is one item by itself
			on := len(r.Permissions) == 0 && (want == 0 || r.Verdict == want) && p.take(func() any { return g })
			for _, perm := range r.Permissions {
				if want != 0 && perm.Verdict != want && r.Verdict != want {
					continue
				}
				if p.take(func() any {
					if on {
						return perm
					}
					return []any{g, perm}
				}) {
					g.Permissions, on = append(g.Permissions, perm), true
				}
			}
			if on {
				out.Grants = append(out.Grants, g)
			}
		}
	}
	out.Page = p.Page
	text := out.text() + fmt.Sprintf("Permissions of %q by name: %s. This answer has permissions %s.", out.Subject, out.PermissionCounts, p)
	return out, strings.Join(slices.DeleteFunc([]string{text, out.AlsoBoundAs, out.AlsoThroughGroups}, func(s string) bool { return s == "" }), " "), nil
}

// subject finds a subject of the report. One that is not there may still hold
// something, which the error says.
func subject(a Analysis, name string) (report.SubjectReport, error) {
	i := slices.IndexFunc(a.Report.Subjects, func(sr report.SubjectReport) bool { return sr.Subject.String() == name })
	if i >= 0 {
		return a.Report.Subjects[i], nil
	}
	if who, err := parseSubject(name); err == nil {
		if other := otherSpelling(a.Report, who); other != "" {
			return report.SubjectReport{}, fmt.Errorf("the report of cluster %q has no %q: its bindings name the same identity as %q, so explain that", a.Report.Cluster, name, other)
		}
	}
	return report.SubjectReport{}, fmt.Errorf("the report of cluster %q has no %q. That does not mean it can do nothing: a group may grant it something, "+
		"and %d control-plane identities are hidden (kuberbacguard mcp --include-system shows them). find_subject searches by part of a name",
		a.Report.Cluster, name, a.Report.ExcludedSubjects)
}

// otherSpelling is the subject of r that is the identity who under its other
// name, "" if there is none: a binding may list a ServiceAccount as a User, by
// its username, and the report has a subject for each spelling.
func otherSpelling(r report.Report, who rbac.Subject) string {
	for _, sr := range r.Subjects {
		if sr.Subject != who && sr.Subject.Requester() == who.Requester() {
			return sr.Subject.String()
		}
	}
	return ""
}

// throughGroups says that groups may grant who more. Every ServiceAccount is
// in three groups that Kubernetes defines; those the report has are named.
func throughGroups(r report.Report, who rbac.Subject) string {
	const more = "Permissions it holds through a group are not here: explain the group instead."
	switch who.Kind {
	case rbac.KindGroup:
		return ""
	case rbac.KindUser:
		return more
	}
	var in []string
	for _, sr := range r.Subjects {
		g := sr.Subject
		if g.Kind == rbac.KindGroup && slices.Contains([]string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + who.Namespace}, g.Name) {
			in = append(in, g.String())
		}
	}
	if len(in) == 0 {
		return more
	}
	return more + " It is always in " + quoted(in) + "."
}

// observed are the requests each grant of who allowed.
func observed(findings []rbac.Finding, who rbac.Subject) map[rbac.GrantRef][]rbac.Observed {
	out := map[rbac.GrantRef][]rbac.Observed{}
	for _, f := range findings {
		if f.Grant.Subject == who && len(f.Observed) > 0 {
			out[f.Grant.Ref()] = f.Observed
		}
	}
	return out
}

// dangerLists are the lists of the dangerous tool: the report's, and used.
var dangerLists = []struct {
	name     string
	proposes bool
	rows     func(report.Report) []rbac.RiskRow
}{
	{"remove", true, func(r report.Report) []rbac.RiskRow { return r.Risks.Remove }},
	{"narrow", true, func(r report.Report) []rbac.RiskRow { return r.Risks.Narrow }},
	{"review", false, func(r report.Report) []rbac.RiskRow { return r.Risks.Review }},
	{"kept", false, func(r report.Report) []rbac.RiskRow { return r.Risks.Kept }},
	{"used", false, usedDangers},
}

// Danger is a grant in one of the lists.
type Danger struct {
	List string `json:"list"`
	rbac.RiskRow
}

// dangers are the rows of every list, most dangerous first.
func dangers(r report.Report) []Danger {
	var out []Danger
	for _, l := range dangerLists {
		for _, row := range l.rows(r) {
			out = append(out, Danger{l.name, row})
		}
	}
	slices.SortStableFunc(out, func(a, b Danger) int { return cmp.Compare(b.Level, a.Level) })
	return out
}

// usedDangers are the grants with a dangerous permission that is in use. The
// report's lists leave them out, since there is nothing to do about them, but
// without them an assistant would answer "who can read Secrets?" wrongly. Like
// the report's lists it skips what Kubernetes manages.
func usedDangers(r report.Report) []rbac.RiskRow {
	var out []rbac.RiskRow
	for _, sr := range r.Subjects {
		for _, b := range sr.Bindings {
			if b.Managed.Binding && b.Managed.Role {
				continue
			}
			for _, rule := range b.Rules {
				row := rbac.RiskRow{Subject: sr.Subject, GrantRef: rbac.GrantRef{Binding: b.Binding, Role: b.Role, RuleIndex: rule.RuleIndex}}
				for _, p := range rule.Permissions {
					if p.Verdict != rbac.Used || p.Risk.ID == "" {
						continue
					}
					row.Permissions, row.Level = append(row.Permissions, p), max(row.Level, p.Risk.Level)
					if !slices.Contains(row.IDs, p.Risk.ID) {
						row.IDs = append(row.IDs, p.Risk.ID)
					}
				}
				if len(row.Permissions) > 0 {
					out = append(out, row)
				}
			}
		}
	}
	return out
}

type dangerArgs struct {
	clusterArg
	Query string `json:"query,omitempty" jsonschema:"only subjects that contain this, as in find_subject"`
	List  string `json:"list,omitempty" jsonschema:"only this list: remove, narrow, review, kept or used"`
	Level string `json:"level,omitempty" jsonschema:"only this level or above: Medium, High or Critical"`
	pageArgs
}

func (s *server) dangerous(ctx context.Context, in dangerArgs) (any, string, error) {
	p, err := in.pager(defaultLimit, maxLimit)
	if err != nil {
		return nil, "", err
	}
	var least rbac.RiskLevel
	if in.Level != "" && least.UnmarshalText([]byte(in.Level)) != nil {
		return nil, "", fmt.Errorf("level %q is not Medium, High or Critical", in.Level)
	}
	known := false
	for _, l := range dangerLists {
		known = known || l.name == in.List
	}
	if in.List != "" && !known {
		return nil, "", fmt.Errorf("list %q is not remove, narrow, review, kept or used", in.List)
	}
	a, err := s.analysis(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Head
		// Hidden and Managed count the rows the report leaves out.
		Hidden  int `json:"hidden"`
		Managed int `json:"managed"`
		Page
		Grants []Danger `json:"grants"`
		// Catalogue says what each id gives an attacker.
		Catalogue map[string]string `json:"catalogue"`
	}{Head: head(a), Hidden: a.Report.Risks.Hidden, Managed: a.Report.Risks.Managed, Grants: []Danger{}, Catalogue: map[string]string{}}
	levels := map[rbac.RiskLevel]int{}
	for _, d := range dangers(a.Report) {
		if d.Level < least || in.List != "" && d.List != in.List || !matches(d.Subject, in.Query) {
			continue
		}
		levels[d.Level]++
		if p.take(func() any { return d }) {
			out.Grants = append(out.Grants, d)
			for _, id := range d.IDs {
				out.Catalogue[id] = a.Report.Risks.Catalogue[id]
			}
		}
	}
	out.Page = p.Page
	text := out.text() + fmt.Sprintf("Dangerous grants %s", p)
	if len(levels) > 0 {
		text += ": " + levelCounts(levels)
	}
	return out, text + ". A grant can be in more than one list.", nil
}

type suggestArgs struct {
	clusterArg
	Subject string `json:"subject" jsonschema:"ServiceAccount:<namespace>/<name> or User:<name>"`
}

func (s *server) suggestRole(ctx context.Context, in suggestArgs) (any, string, error) {
	id, err := rbac.ParseSubject(in.Subject)
	if err != nil {
		return nil, "", fmt.Errorf("subject: %w", err)
	}
	name, err := s.cluster(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	p, err := s.Source.Plan(ctx, name, id)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Head
		Subject string `json:"subject"`
		// Name names every object the YAML creates.
		Name string `json:"name"`
		// Drops and Narrows count the permissions it loses in full and in part.
		Drops   int `json:"drops"`
		Narrows int `json:"narrows"`
		// Keeps are bindings that still grant it something afterwards.
		Keeps      []rbac.Kept `json:"keeps,omitempty"`
		Notes      []string    `json:"notes,omitempty"`
		Confidence []string    `json:"confidence"`
		YAML       string      `json:"yaml"`
	}{Head: head(p.Analysis), Subject: p.Subject.String(), Name: p.Name, Drops: len(p.Dropped), Narrows: len(p.Narrowed),
		Keeps: p.Keep, Notes: p.Notes, Confidence: p.Report.Confidence, YAML: p.YAML}
	return out, out.text() + fmt.Sprintf("The YAML gives %q roles of its own named %s. It loses %d permissions in full and %d in part, and %d bindings still grant it something. "+
		"Nothing was applied. The comments of the YAML hold the steps, in order; show them and the confidence lines with it.",
		out.Subject, out.Name, out.Drops, out.Narrows, len(out.Keeps)), nil
}

type exceptionsArgs struct {
	clusterArg
	pageArgs
}

func (s *server) listExceptions(ctx context.Context, in exceptionsArgs) (any, string, error) {
	p, err := in.pager(defaultLimit, maxLimit)
	if err != nil {
		return nil, "", err
	}
	name, err := s.cluster(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	all, err := s.Source.Exceptions(ctx, name)
	if err != nil {
		return nil, "", err
	}
	out := struct {
		Cluster string `json:"cluster"`
		Page
		Exceptions []rbac.Exception `json:"exceptions"`
	}{Cluster: name, Exceptions: []rbac.Exception{}}
	for _, e := range all {
		if p.take(func() any { return e }) {
			out.Exceptions = append(out.Exceptions, e)
		}
	}
	out.Page = p.Page
	return out, fmt.Sprintf("Cluster %q. Exceptions in force %s.", name, p), nil
}

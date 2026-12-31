// Package rbac holds KubeRBACGuard's domain types and the pure RBAC logic
// shared by collection and analysis: rule matching, grant expansion and
// aggregated ClusterRole tracing.
package rbac

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
)

type SubjectKind string

const (
	KindUser           SubjectKind = "User"
	KindGroup          SubjectKind = "Group"
	KindServiceAccount SubjectKind = "ServiceAccount"
)

const serviceAccountPrefix = "system:serviceaccount:"

// Subject is either an observed requester (User or ServiceAccount) or a
// binding subject (User, Group or ServiceAccount).
type Subject struct {
	Kind      SubjectKind `json:"kind"`
	Name      string      `json:"name"`
	Namespace string      `json:"namespace,omitempty"`
}

// ParseUser maps an authenticated username to a subject:
// system:serviceaccount:<ns>:<name> is a ServiceAccount, anything else a User.
func ParseUser(username string) Subject {
	if rest, ok := strings.CutPrefix(username, serviceAccountPrefix); ok {
		ns, name, ok := strings.Cut(rest, ":")
		if ok && ns != "" && name != "" && !strings.Contains(name, ":") {
			return Subject{Kind: KindServiceAccount, Namespace: ns, Name: name}
		}
	}
	return Subject{Kind: KindUser, Name: username}
}

// Requester is s as the requests it makes name it. RBAC also takes a
// ServiceAccount by its username, as a User.
func (s Subject) Requester() Subject {
	if s.Kind == KindUser {
		return ParseUser(s.Name)
	}
	return s
}

// Username is the name the API server authenticates the subject as. Groups have none.
func (s Subject) Username() string {
	switch s.Kind {
	case KindServiceAccount:
		return serviceAccountPrefix + s.Namespace + ":" + s.Name
	case KindUser:
		return s.Name
	}
	return ""
}

func (s Subject) String() string {
	if s.Namespace != "" {
		return string(s.Kind) + ":" + s.Namespace + "/" + s.Name
	}
	return string(s.Kind) + ":" + s.Name
}

// AccessKey is one distinct authorized request shape. Name is empty unless the
// (apiGroup, resource) pair is named in some resourceNames rule.
type AccessKey struct {
	Cluster        string  `json:"cluster"`
	Subject        Subject `json:"subject"`
	Verb           string  `json:"verb"`
	APIGroup       string  `json:"apiGroup"`
	Resource       string  `json:"resource,omitempty"`
	Subresource    string  `json:"subresource,omitempty"`
	Namespace      string  `json:"namespace,omitempty"`
	Name           string  `json:"name,omitempty"`
	NonResourceURL string  `json:"nonResourceURL,omitempty"`
}

// Request is the authorizer's view of an access, as RuleAllows consumes it.
func (k AccessKey) Request() Request {
	if k.NonResourceURL != "" {
		return Request{Verb: k.Verb, Path: k.NonResourceURL}
	}
	return Request{
		Verb:            k.Verb,
		APIGroup:        k.APIGroup,
		Resource:        k.Resource,
		Subresource:     k.Subresource,
		Name:            k.Name,
		ResourceRequest: true,
	}
}

// CombinedResource is "resource" or "resource/subresource", the form RBAC rules use.
func (k AccessKey) CombinedResource() string {
	if k.Subresource == "" {
		return k.Resource
	}
	return k.Resource + "/" + k.Subresource
}

type Usage struct {
	AccessKey
	Count     int64     `json:"count"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// Groups are the groups the requester had on any request of the key,
	// and CommonGroups those it had on every one: a Group binding allowed
	// all of the key's requests only if its group is in CommonGroups.
	Groups       []string `json:"groups,omitempty"`
	CommonGroups []string `json:"commonGroups,omitempty"`
}

// Window describes what the collector observed for one cluster.
type Window struct {
	Cluster string `json:"cluster"`
	// ClusterUID is the identity of the cluster that owns the window: the
	// UID of its ClusterRole cluster-admin, or the one its collector was
	// given. Empty until a collector that knows it flushes; a flush with
	// another identity is refused.
	ClusterUID string    `json:"clusterUID,omitempty"`
	Start      time.Time `json:"start,omitzero"`
	End        time.Time `json:"end,omitzero"`
	// ObservedFrom is set only when Start was moved later to count usage
	// within an idle threshold before End; it keeps the collector's start.
	ObservedFrom  time.Time `json:"observedFrom,omitzero"`
	EventsSeen    int64     `json:"eventsSeen"`
	EventsCounted int64     `json:"eventsCounted"`
	EventsDenied  int64     `json:"eventsDenied"`
	// The other events credited no one. EventsDuplicate are later stages of
	// a request already counted, EventsReceived its RequestReceived stage,
	// EventsUndecided carry no authorizer decision or no stage, and
	// EventsUnauthenticated failed authentication, so no authorizer saw them. A window
	// recorded before these were kept has them at 0, so they may add up to
	// less than EventsSeen less EventsCounted and EventsDenied.
	EventsDuplicate       int64 `json:"eventsDuplicate,omitempty"`
	EventsReceived        int64 `json:"eventsReceived,omitempty"`
	EventsUndecided       int64 `json:"eventsUndecided,omitempty"`
	EventsUnauthenticated int64 `json:"eventsUnauthenticated,omitempty"`
	// EventsMalformed counts log lines that did not decode as an audit event.
	EventsMalformed int64    `json:"eventsMalformed"`
	Sources         []string `json:"sources,omitempty"`
	// NamedResources are the rule patterns whose object names were recorded,
	// and since when. A resourceNames rule is observable only if all of its
	// patterns were recorded for the whole window.
	NamedResources []NamedResource `json:"namedResources,omitempty"`
	// Gaps describe stretches of the log the collector could not read, or
	// in which one class of request was not delivered.
	Gaps []Gap `json:"gaps,omitempty"`
	// WebhookBatches counts EventList deliveries to a webhook source.
	WebhookBatches WebhookBatches `json:"webhookBatches,omitzero"`
	// EventsTruncated counts log lines cut short by the log service that were
	// still counted as allowed requests from their user, verb and object.
	EventsTruncated int64 `json:"eventsTruncated,omitempty"`
	// Seen holds, per class of request, the first and last event of that
	// class, of any subject and decision.
	Seen map[string]Span `json:"seen,omitempty"`
	// Settled is set by a source that reads a log arriving out of order:
	// every record dated before it has been read. Records dated after it
	// that reached the log late are read later.
	Settled time.Time `json:"settled,omitzero"`
	// AuditPolicies are the policies the API server logged by, as far as a
	// collector or the reader was given them.
	AuditPolicies []AuditPolicy `json:"-"`
}

// AuditPolicy is an audit policy, and the part of the log it is known to be
// of.
type AuditPolicy struct {
	// First and Last are the times of the first and the last event that a
	// collector read which was given this policy. Both are zero for one that
	// was given to the reader.
	First time.Time `json:"first,omitzero"`
	Last  time.Time `json:"last,omitzero"`
	// Policy is its text.
	Policy string `json:"policy"`
}

// PoliciesInForce returns the audit policies of the window: those given to the
// reader, those of a part of it, and the last one any collector was given,
// which nothing says has changed since.
func (w Window) PoliciesInForce() []AuditPolicy {
	var last time.Time
	for _, p := range w.AuditPolicies {
		if p.Last.After(last) {
			last = p.Last
		}
	}
	return slices.DeleteFunc(slices.Clone(w.AuditPolicies), func(p AuditPolicy) bool {
		return !p.Last.IsZero() && p.Last.Before(w.Start) && p.Last.Before(last)
	})
}

// Gap is a stretch of event time in which the log, or one class of request
// in it, was not read. A zero From or To means that end is not known.
type Gap struct {
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// Class is empty for the whole log, otherwise one of Classes.
	Class string `json:"class,omitempty"`
	Msg   string `json:"msg"`
	// Quiet marks a stretch of the whole log in which nothing was written:
	// the API server was stopped or was not logging. It was read, so it
	// hides no record, but it is not time the log covered either.
	Quiet bool `json:"quiet,omitempty"`
}

// UnmarshalJSON also reads the plain message an earlier version stored.
func (g *Gap) UnmarshalJSON(b []byte) error {
	var msg string
	if json.Unmarshal(b, &msg) == nil {
		*g = Gap{Msg: msg}
		return nil
	}
	type plain Gap
	return json.Unmarshal(b, (*plain)(g))
}

// Overlaps reports whether the gap touches [from, to]. An unknown end
// reaches as far as it can.
func (g Gap) Overlaps(from, to time.Time) bool {
	return (g.From.IsZero() || !g.From.After(to)) && (g.To.IsZero() || g.To.After(from))
}

// Coverage splits the window's span into the time the log covered, the
// time it was not read and the time nothing was written. Only gaps of the
// whole log count; a stretch that is both unread and quiet counts as unread.
func (w Window) Coverage() (covered, unread, quiet time.Duration) {
	span := w.End.Sub(w.Start)
	if span <= 0 {
		return 0, 0, 0
	}
	lost := w.stretches(func(g Gap) bool { return !g.Quiet })
	silent := w.stretches(func(g Gap) bool { return g.Quiet })
	for _, l := range lost {
		unread += l.to.Sub(l.from)
	}
	for _, s := range silent {
		quiet += s.to.Sub(s.from)
		for _, l := range lost {
			if from, to := latest(s.from, l.from), earliest(s.to, l.to); to.After(from) {
				quiet -= to.Sub(from)
			}
		}
	}
	return span - unread - quiet, unread, quiet
}

// Covered are the stretches of the window that the log covered, in order.
func (w Window) Covered() []Span {
	var out []Span
	from := w.Start
	for _, hole := range w.stretches(func(Gap) bool { return true }) {
		if hole.from.After(from) {
			out = append(out, Span{from, hole.from})
		}
		from = hole.to
	}
	if w.End.After(from) {
		out = append(out, Span{from, w.End})
	}
	return out
}

// CoveredSince is the latest time from which the log covered d before the
// window's end, or Start if it covered less.
func (w Window) CoveredSince(d time.Duration) time.Time {
	holes := w.stretches(func(Gap) bool { return true })
	at := w.End
	for i := len(holes) - 1; i >= 0; i-- {
		run := at.Sub(holes[i].to)
		if run >= d {
			break
		}
		d -= run
		at = holes[i].from
	}
	if at.Sub(w.Start) < d {
		return w.Start
	}
	return at.Add(-d)
}

type stretch struct{ from, to time.Time }

// stretches returns the whole-log gaps that keep selects, clipped to the
// window and joined where they overlap, in order. An unknown end reaches
// the window's edge.
func (w Window) stretches(keep func(Gap) bool) []stretch {
	var all []stretch
	for _, g := range w.Gaps {
		if g.Class != "" || !keep(g) || !g.Overlaps(w.Start, w.End) {
			continue
		}
		from, to := latest(g.From, w.Start), g.To
		if to.IsZero() || to.After(w.End) {
			to = w.End
		}
		if to.After(from) {
			all = append(all, stretch{from, to})
		}
	}
	slices.SortFunc(all, func(a, b stretch) int { return a.from.Compare(b.from) })
	var out []stretch
	for _, s := range all {
		if n := len(out); n > 0 && !s.from.After(out[n-1].to) {
			out[n-1].to = latest(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return out
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Span is the first and last time something was seen.
type Span struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Classes are the kinds of request whose silence a window tracks: an audit
// policy or a provider can leave one out of the log while the rest flows.
var Classes = []string{"verb:get", "verb:list", "verb:watch"}

// Unseen lists the verbs of the classes no request of anyone was in from the
// window's start on.
func (w Window) Unseen() []string {
	var out []string
	for _, class := range Classes {
		if s, ok := w.Seen[class]; !ok || s.Last.Before(w.Start) {
			out = append(out, strings.TrimPrefix(class, "verb:"))
		}
	}
	return out
}

// ClassOf returns the tracked class of a request verb, or "".
func ClassOf(verb string) string {
	switch verb {
	case "get", "list", "watch":
		return "verb:" + verb
	}
	return ""
}

// WebhookBatches counts webhook deliveries. Received batches were committed
// with their events. Rejected counts distinct batches answered 400 or 413:
// the API server tries those like any failed batch, five times over about
// 90 seconds, and then drops them, so their events are missing. Retries of
// a rejected batch the collector still remembers are not counted again.
// Throttled counts deliveries answered 429 because the collector was busy,
// one per attempt; the API server retries them too, so only a batch refused
// on every attempt is missing. Batches answered 5xx are counted only in
// metrics, because the store that would record them is what failed.
type WebhookBatches struct {
	Received  int64 `json:"received"`
	Rejected  int64 `json:"rejected"`
	Throttled int64 `json:"throttled,omitempty"`
}

// NamedResource is an (apiGroup, resource) pattern taken verbatim from a rule
// that lists resourceNames. A zero Since means names were recorded from the
// start of the window. Otherwise Since is the last event read before names
// were recorded, so a request at Since itself may lack its name.
type NamedResource struct {
	APIGroup string    `json:"apiGroup"`
	Resource string    `json:"resource"`
	Since    time.Time `json:"since,omitzero"`
}

// Cursor is an opaque per-source resume position plus the normalizer's
// in-flight request IDs, saved in the same transaction as the counts.
type Cursor struct {
	Source   string   `json:"source"`
	Position []byte   `json:"position,omitempty"`
	Pending  []string `json:"pending,omitempty"`
}

// SnapshotCommand writes a Snapshot to standard output as a file that
// kube.ReadSnapshotFile reads. Without the last flag kubectl leaves out
// managedFields, and nothing in the file can read Unused.
const SnapshotCommand = "kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields"

// Snapshot is the RBAC state read from the API at one point in time.
type Snapshot struct {
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
}

type ObjectRef struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func (o ObjectRef) String() string {
	if o.Namespace != "" {
		return o.Kind + " " + o.Namespace + "/" + o.Name
	}
	return o.Kind + " " + o.Name
}

// RuleRef locates one rule inside a role.
type RuleRef struct {
	Role      ObjectRef `json:"role"`
	RuleIndex int       `json:"ruleIndex"`
}

func (r RuleRef) String() string { return fmt.Sprintf("%s rule %d", r.Role, r.RuleIndex) }

// Grant is one PolicyRule, reached through one binding, for one binding subject.
type Grant struct {
	Subject   Subject           `json:"subject"`
	Binding   ObjectRef         `json:"binding"`
	Role      ObjectRef         `json:"role"`
	RuleIndex int               `json:"ruleIndex"`
	Rule      rbacv1.PolicyRule `json:"rule"`
	// AggregatedFrom lists the non-aggregated child rules this rule of an
	// aggregated ClusterRole was copied from. Edits must go there.
	AggregatedFrom []RuleRef `json:"aggregatedFrom,omitempty"`
}

func (g Grant) RuleRef() RuleRef { return RuleRef{Role: g.Role, RuleIndex: g.RuleIndex} }

// GrantRef names a binding and the role rule it reaches.
type GrantRef struct {
	Binding   ObjectRef `json:"binding"`
	Role      ObjectRef `json:"role"`
	RuleIndex int       `json:"ruleIndex"`
}

func (g Grant) Ref() GrantRef {
	return GrantRef{Binding: g.Binding, Role: g.Role, RuleIndex: g.RuleIndex}
}

// Verdict is a closed enum. The zero value is invalid and refuses to marshal.
type Verdict uint8

const (
	verdictInvalid Verdict = iota
	Used
	Unused
	Unobservable
	Redundant
	// Excepted is Unused kept on purpose by an active Exception: it is
	// never proposed for removal, and narrowed rules keep it.
	Excepted
)

var verdictNames = [...]string{"", "Used", "Unused", "Unobservable", "Redundant", "Excepted"}

func (v Verdict) String() string {
	if int(v) < len(verdictNames) {
		return verdictNames[v]
	}
	return ""
}

func (v Verdict) MarshalText() ([]byte, error) {
	if v == verdictInvalid || int(v) >= len(verdictNames) {
		return nil, fmt.Errorf("invalid verdict %d", v)
	}
	return []byte(verdictNames[v]), nil
}

func (v *Verdict) UnmarshalText(b []byte) error {
	for i, n := range verdictNames {
		if i > 0 && n == string(b) {
			*v = Verdict(i)
			return nil
		}
	}
	return fmt.Errorf("unknown verdict %q", b)
}

// Action is a closed enum. RemoveRule and NarrowRule are the role edits a
// Suggestion proposes; the others are the safe actions of a RiskRow.
type Action uint8

const (
	actionInvalid Action = iota
	RemoveRule
	NarrowRule
	// RemoveSubject takes the subject out of the binding, or deletes the
	// binding when it has no other subject.
	RemoveSubject
	// EditRole takes the permissions out of the roles in RiskRow.Targets.
	EditRole
	// SeparateRole gives the subject its own role without the permissions,
	// because others need the shared one or an edit to it would not last.
	SeparateRole
)

var actionNames = [...]string{"", "RemoveRule", "NarrowRule", "RemoveSubject", "EditRole", "SeparateRole"}

func (a Action) String() string {
	if int(a) < len(actionNames) {
		return actionNames[a]
	}
	return ""
}

func (a Action) MarshalText() ([]byte, error) {
	if a == actionInvalid || int(a) >= len(actionNames) {
		return nil, fmt.Errorf("invalid action %d", a)
	}
	return []byte(actionNames[a]), nil
}

func (a *Action) UnmarshalText(b []byte) error {
	for i, n := range actionNames {
		if i > 0 && n == string(b) {
			*a = Action(i)
			return nil
		}
	}
	return fmt.Errorf("unknown action %q", b)
}

// Suggestion is a role edit computed from the usage of every grant that
// reaches the edited rule, so applying it cannot break another subject.
type Suggestion struct {
	Action  Action              `json:"action"`
	Targets []RuleRef           `json:"targets"`
	Rules   []rbacv1.PolicyRule `json:"rules,omitempty"`
	Note    string              `json:"note,omitempty"`
}

// RiskLevel is a closed enum, ordered. The zero value is no risk and refuses
// to marshal.
type RiskLevel uint8

const (
	riskNone RiskLevel = iota
	Medium
	High
	Critical
)

var riskLevelNames = [...]string{"", "Medium", "High", "Critical"}

func (l RiskLevel) String() string {
	if int(l) < len(riskLevelNames) {
		return riskLevelNames[l]
	}
	return ""
}

func (l RiskLevel) MarshalText() ([]byte, error) {
	if l == riskNone || int(l) >= len(riskLevelNames) {
		return nil, fmt.Errorf("invalid risk level %d", l)
	}
	return []byte(riskLevelNames[l]), nil
}

func (l *RiskLevel) UnmarshalText(b []byte) error {
	for i, n := range riskLevelNames {
		if i > 0 && n == string(b) {
			*l = RiskLevel(i)
			return nil
		}
	}
	return fmt.Errorf("unknown risk level %q", b)
}

// Risk is a catalogue entry that a permission reaches, at the level it has
// where the permission is granted.
type Risk struct {
	Level RiskLevel `json:"level"`
	ID    string    `json:"id"`
}

// RiskRow is the dangerous permissions one grant has in one list of Risks.
type RiskRow struct {
	Subject Subject `json:"subject"`
	GrantRef
	// Level is the highest of IDs, the catalogue entries the row is about,
	// most dangerous first.
	Level       RiskLevel    `json:"level"`
	IDs         []string     `json:"ids"`
	Permissions []Permission `json:"permissions"`
	// Action is safe for every grant that shares the rule. A row under
	// Review has none.
	Action Action `json:"action,omitzero"`
	// Targets are the rules an EditRole changes.
	Targets []RuleRef `json:"targets,omitempty"`
	// Everyone is set when the subject stands for everyone, such as
	// system:authenticated.
	Everyone bool `json:"everyone,omitempty"`
	// Why is what the log cannot show: for a row under Review, why it needs a
	// person; for one under Narrow, uses of the wildcard to rule out first.
	Why string `json:"why,omitempty"`
}

// Risks lists the dangerous permissions, most dangerous first. They are
// computed from the verdicts and change none.
type Risks struct {
	// Remove holds permissions that were never used.
	Remove []RiskRow `json:"remove"`
	// Narrow holds wildcards that reach dangers never used through them.
	Narrow []RiskRow `json:"narrow"`
	// Review holds dangers whose use the log cannot show, and all that
	// everyone holds.
	Review []RiskRow `json:"review"`
	// Kept holds the dangerous permissions an exception keeps, so that an
	// exception never hides one. Each permission names its exception.
	Kept []RiskRow `json:"kept"`
	// Hidden and Managed count the rows left out: the subject is a hidden
	// control-plane identity, or Kubernetes manages both the binding and the
	// role. Excepted counts the rows of Kept.
	Hidden   int `json:"hidden"`
	Managed  int `json:"managed"`
	Excepted int `json:"excepted"`
	// Catalogue says what each entry named in the report gives an attacker.
	Catalogue map[string]string `json:"catalogue"`
}

// Permission is one (verb, apiGroup, resource) or (verb, nonResourceURL)
// tuple of a rule's cross product, with its own verdict.
type Permission struct {
	Verb           string  `json:"verb"`
	APIGroup       string  `json:"apiGroup"`
	Resource       string  `json:"resource,omitempty"`
	NonResourceURL string  `json:"nonResourceURL,omitempty"`
	Verdict        Verdict `json:"verdict"`
	Count          int64   `json:"count"`
	Reason         string  `json:"reason,omitempty"`
	// HeldSince is set when the permission is Unobservable for its date, and
	// is that date. It can be judged once the window starts after it. A date
	// with no time is after every start.
	HeldSince Date `json:"heldSince,omitzero"`
	// Exception is the ID of the exception that keeps an Excepted permission.
	Exception string `json:"exception,omitempty"`
	// Risk is the most dangerous catalogue entry the permission reaches,
	// whatever its verdict.
	Risk Risk `json:"risk,omitzero"`
}

// Observed is one kind of request a grant allowed: its verb and resource,
// with the subresource as RBAC names it, or its non-resource URL.
type Observed struct {
	Verb           string    `json:"verb"`
	APIGroup       string    `json:"apiGroup"`
	Resource       string    `json:"resource,omitempty"`
	NonResourceURL string    `json:"nonResourceURL,omitempty"`
	Count          int64     `json:"count"`
	LastSeen       time.Time `json:"lastSeen"`
}

type Finding struct {
	Grant         Grant        `json:"grant"`
	Verdict       Verdict      `json:"verdict"`
	MatchedCount  int64        `json:"matchedCount"`
	ObservedVerbs []string     `json:"observedVerbs,omitempty"`
	Permissions   []Permission `json:"permissions"`
	// Reason explains an Unobservable verdict.
	Reason string `json:"reason,omitempty"`
	// CoveredBy names the grants that also allowed every request of a Redundant grant.
	CoveredBy []GrantRef `json:"coveredBy,omitempty"`
	Note      string     `json:"note,omitempty"`
	// StaysInRole is set on an Unused grant whose rule other bindings of the
	// same role use or except: the rule stays, and this subject should leave
	// the binding instead.
	StaysInRole bool        `json:"staysInRole,omitempty"`
	Suggestion  *Suggestion `json:"suggestion,omitempty"`
	// System is true when the default exclusion list matched the subject.
	// Such findings appear only with Options.IncludeSystem.
	System bool `json:"system,omitempty"`
	// Observed are the requests the grant allowed, one per verb and
	// resource or URL, across namespaces and object names.
	Observed []Observed `json:"observed,omitempty"`
}

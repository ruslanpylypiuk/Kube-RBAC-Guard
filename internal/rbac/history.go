package rbac

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Atom is the smallest thing an object grants, and the unit that has a date:
// a ResourceAtom or a URLAtom of a role, or a Subject of a binding. Atoms are
// compared byte for byte, and two of different types are never equal.
type Atom interface{ atom() }

// ResourceAtom is one verb on one resource. Without Named the rule has no
// resourceNames and means every object. With it Name is one of them, and ""
// allows only a request that names no object.
type ResourceAtom struct {
	Verb, APIGroup, Resource string
	Named                    bool
	Name                     string
}

// URLAtom is one verb on one non-resource URL.
type URLAtom struct{ Verb, NonResourceURL string }

func (ResourceAtom) atom() {}
func (URLAtom) atom()      {}
func (Subject) atom()      {}

// OwnTime is what an object itself tells of when it last changed. Kubernetes
// dates neither a rule nor a subject, only the object and, in managedFields,
// the last write of each of its managers.
type OwnTime struct {
	// Changed is the later of the object's creation and its latest time in
	// managedFields, a whole second. The write may have changed a label alone.
	Changed time.Time `json:"changed"`
	// Known is set when an entry of managedFields that owns the object's part
	// has a time. A change of any other part leaves no trace: Kubernetes
	// tracks no write of an object whose managedFields were cleared, and a
	// server-side apply that takes over a field without changing it records
	// no time.
	Known bool `json:"known"`
}

// OwnTimeOf reads the time of an object whose part is the top-level field
// part: rules or subjects.
func OwnTimeOf(m *metav1.ObjectMeta, part string) OwnTime {
	own := OwnTime{Changed: m.CreationTimestamp.UTC()}
	for _, e := range m.ManagedFields {
		if e.Time.IsZero() {
			continue
		}
		own.Changed = latest(own.Changed, e.Time.UTC())
		own.Known = own.Known || owns(e.FieldsV1, "f:"+part)
	}
	return own
}

// owns reports whether a managedFields entry owns a top-level field.
func owns(f *metav1.FieldsV1, field string) bool {
	var fields map[string]json.RawMessage
	if f == nil || json.Unmarshal(f.GetRawBytes(), &fields) != nil {
		return false
	}
	_, ok := fields[field]
	return ok
}

// DatedBy says where a Date comes from.
type DatedBy string

const (
	// ByRead is a collector's read that found the atom new.
	ByRead DatedBy = "read"
	// ByUnread is a collector's read after a stretch that nobody read, which
	// could not tell that the atom is older.
	ByUnread DatedBy = "unread"
	// ByOwn is the object's own time, at the cluster's first read. The write
	// may be up to a second later.
	ByOwn DatedBy = "own"
	// ByReader is the read of a report or a page, which found the atom new
	// after the last collector's. It has no time.
	ByReader DatedBy = "reader"
	// ByLog is the audit log's record of the creation of a ServiceAccount.
	ByLog DatedBy = "log"
	// ByNone is no time of any kind, as in a file without managedFields.
	ByNone DatedBy = "none"
)

// Date is since when an atom is known to be granted. One with no time is
// later than any other: nothing tells that the atom is older.
type Date struct {
	At time.Time `json:"at,omitzero"`
	By DatedBy   `json:"by"`
}

// After reports whether d is later than o.
func (d Date) After(o Date) bool {
	return !o.At.IsZero() && (d.At.IsZero() || d.At.After(o.At))
}

// Part is what of an object can change what it grants: the rules of a role,
// or the subjects of a binding, whose roleRef cannot change.
type Part struct {
	Rules    []rbacv1.PolicyRule `json:"rules,omitempty"`
	Subjects []rbacv1.Subject    `json:"subjects,omitempty"`
}

// Read is one list of a cluster's RBAC.
type Read struct {
	// Began is when the list began, on the database's clock.
	Began time.Time
	// New is the date of what this read finds new.
	New Date
	// Objects are sorted by Ref, each once.
	Objects []ReadObject
}

type ReadObject struct {
	Ref  ObjectRef
	UID  string
	Own  OwnTime
	Part Part
}

// ReadOf is the read that gave s. It shares the rules and subjects of s.
func ReadOf(s Snapshot, began time.Time, found Date) Read {
	objects := make([]ReadObject, 0, len(s.Roles)+len(s.ClusterRoles)+len(s.RoleBindings)+len(s.ClusterRoleBindings))
	add := func(ref ObjectRef, m *metav1.ObjectMeta, field string, p Part) {
		objects = append(objects, ReadObject{Ref: ref, UID: string(m.UID), Own: OwnTimeOf(m, field), Part: p})
	}
	for i := range s.ClusterRoles {
		r := &s.ClusterRoles[i]
		add(ObjectRef{Kind: KindClusterRole, Name: r.Name}, &r.ObjectMeta, "rules", Part{Rules: r.Rules})
	}
	for i := range s.ClusterRoleBindings {
		b := &s.ClusterRoleBindings[i]
		add(ObjectRef{Kind: KindClusterRoleBinding, Name: b.Name}, &b.ObjectMeta, "subjects", Part{Subjects: b.Subjects})
	}
	for i := range s.Roles {
		r := &s.Roles[i]
		add(ObjectRef{Kind: KindRole, Namespace: r.Namespace, Name: r.Name}, &r.ObjectMeta, "rules", Part{Rules: r.Rules})
	}
	for i := range s.RoleBindings {
		b := &s.RoleBindings[i]
		add(ObjectRef{Kind: KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, &b.ObjectMeta, "subjects", Part{Subjects: b.Subjects})
	}
	slices.SortStableFunc(objects, func(a, b ReadObject) int { return CompareRefs(a.Ref, b.Ref) })
	// Of an object that a file lists twice the last counts, as in ExpandGrants.
	once := objects[:0]
	for i, o := range objects {
		if i+1 == len(objects) || objects[i+1].Ref != o.Ref {
			once = append(once, o)
		}
	}
	return Read{Began: began, New: found, Objects: once}
}

// History is since when a cluster's objects grant what they grant now, as
// the reads folded into it tell. The zero History is of a cluster never read.
type History struct {
	// From is the date of the cluster's first read.
	From Date
	// Unbroken is the date of the read that ended the latest stretch nobody
	// read. It is From while there was none.
	Unbroken Date
	// CheckedAt is when the last read folded began.
	CheckedAt time.Time
	// Gap is that of the collector that folded last. Fold leaves it alone.
	Gap time.Duration
	// Objects are sorted by Ref, each once.
	Objects []ObjectHistory
	// Births are the ServiceAccounts that the audit log shows created. No read
	// of the RBAC tells them, so no Fold has them: store.UsageAfter adds them
	// to what the verdicts go by.
	Births []Birth
}

// Birth is when the audit log last showed a ServiceAccount created. A
// ServiceAccount without one may be of any age.
type Birth struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	At        time.Time `json:"at"`
}

// ObjectHistory is the dates of what one object grants. Its JSON is the
// stored form.
type ObjectHistory struct {
	Ref ObjectRef `json:"ref"`
	// UID tells an object from another that had its name before.
	UID string `json:"uid"`
	// Own is the object's own time as the last read found it. The next unread
	// stretch is judged by it.
	Own OwnTime `json:"own"`
	// Dated are the object's atoms in groups of one date, oldest first, each
	// atom in one group. Nearly every object has one group, which is then the
	// object's part as written, so that an object that did not change is not
	// expanded.
	Dated []DatedPart `json:"dated"`
}

type DatedPart struct {
	Since Date `json:"since"`
	Part
}

// maxGap is the longest an atom can be gone and come back with its old date.
const maxGap = time.Hour

// maxAtoms is the most atoms Fold expands of an object that changed, on either
// side. A rule is the product of its lists, so a role that fits in one request
// can mean billions. An object above it is dated as a whole by the read, which
// is later than the truth for what it held before.
const maxAtoms = 50_000

// GapFor is how far apart two reads of a collector may begin before the later
// one ends an unread stretch. The half is for the time a list takes: after
// two failed lists the next read begins three refreshes after the last good
// one, or a little later.
func GapFor(refresh time.Duration) time.Duration {
	return min(min(refresh, maxGap)*7/2, maxGap)
}

// Watched reports whether a read that began then follows the last one folded
// closely enough to have seen every lasting change since. A history dated
// after the read, as a database clock set back leaves one, vouches for nothing.
func (h History) Watched(began time.Time, gap time.Duration) bool {
	since := began.Sub(h.CheckedAt)
	return since >= 0 && since <= min(gap, maxGap)
}

// ReadBy returns the history as a reader judges by it: with its own read of s
// folded in, which began then on the database's clock. age is the database's
// time less CheckedAt. What that read finds new has no time, so the outcome is
// the same at every refresh while s and h are.
//
// A read that is not newer than the last one folded finds nothing that h does
// not know of better: the store wrote both in one transaction, or a collector
// folded since. s is then looked up in h, which is what a watched fold of a read
// with no time does: what h lacks is new, and nothing else changes. When h is
// dated after the database's time neither can be told, and its Gap is 0.
func (h History) ReadBy(s Snapshot, began time.Time, age time.Duration) History {
	h.Gap = min(h.Gap, maxGap)
	watched := !began.After(h.CheckedAt) || h.Watched(began, h.Gap)
	if age < 0 {
		h.Gap, watched = 0, false
	}
	return Fold(h, ReadOf(s, began, Date{By: ByReader}), watched)
}

// OwnDates dates the objects of s by what each tells of itself. It is the
// history of a cluster that has none, and of RBAC read from a file.
func OwnDates(s Snapshot) History {
	return Fold(History{}, ReadOf(s, time.Time{}, Date{By: ByNone}), false)
}

// Held is since when the object grants the atom. What the history lacks has
// no time, and so is new.
func (h History) Held(ref ObjectRef, a Atom) Date {
	i, ok := slices.BinarySearchFunc(h.Objects, ref, func(o ObjectHistory, ref ObjectRef) int { return CompareRefs(o.Ref, ref) })
	if ok {
		if g := h.Objects[i].Find(a); g >= 0 {
			return h.Objects[i].Dated[g].Since
		}
	}
	return Date{By: ByNone}
}

// Find returns the index in Dated of the group that holds the atom, -1 when
// the object does not grant it.
func (o ObjectHistory) Find(a Atom) int {
	return slices.IndexFunc(o.Dated, func(g DatedPart) bool { return g.grants(o.Ref, a) })
}

// Folds counts the calls of Fold, for the tests that a reader folds once for
// all it derives from one read of its inputs.
var Folds atomic.Int64

// Fold returns the history after one more read. It is the only code that
// dates. It has no clock and drops no read: the caller folds a cluster's
// reads in the order they began, and says whether this one is Watched.
//
// Every doubt is settled by dating later, because an atom dated too early can
// read Unused before anyone had the time to use it. So the object's own time,
// which a later write can set back, dates only at the first read. After that
// it can only keep a date that the history already holds.
func Fold(h History, r Read, watched bool) History {
	Folds.Add(1)
	r.New.At = r.New.At.Round(0).UTC() // comparable with ==
	first := h.From == Date{}
	next := History{From: r.capped(h.From), Unbroken: r.capped(h.Unbroken), CheckedAt: r.Began, Gap: h.Gap,
		Objects: make([]ObjectHistory, 0, len(r.Objects))}
	if first {
		next.From = r.New
	}
	if first || !watched {
		next.Unbroken = r.New
	}
	again := r.New // of what an unread stretch leaves in doubt
	if again.By == ByRead {
		again.By = ByUnread
	}

	old := h.Objects
	for _, o := range r.Objects {
		for len(old) > 0 && CompareRefs(old[0].Ref, o.Ref) < 0 {
			old = old[1:]
		}
		n := ObjectHistory{Ref: o.Ref, UID: o.UID, Own: o.Own}
		switch {
		case first && o.Own.Known:
			n.Dated = whole(Date{At: o.Own.Changed, By: ByOwn}, o.Part)
		case len(old) == 0 || old[0].Ref != o.Ref || old[0].UID != o.UID:
			n.Dated = whole(r.New, o.Part)
		case watched:
			n.Dated, _ = r.carry(o, old[0])
		default:
			was, same := old[0].Own, false
			if was.Known && o.Own.Known && was.Changed.Equal(o.Own.Changed) {
				n.Dated, same = r.carry(o, old[0])
			}
			if !same {
				n.Dated = whole(again, o.Part)
			}
		}
		next.Objects = append(next.Objects, n)
	}
	return next
}

func whole(since Date, p Part) []DatedPart { return []DatedPart{{Since: since, Part: p}} }

// capped is a date the history holds, brought down to the read's own when it
// is later: a database clock that was set back left it, or a copy from a
// store with a faster clock.
func (r Read) capped(d Date) Date {
	if d.After(r.New) {
		return r.New
	}
	return d
}

// carry dates the atoms of o by was: those was holds keep their dates, and
// the others are new. same reports that o and was hold the same atoms.
func (r Read) carry(o ReadObject, was ObjectHistory) (dated []DatedPart, same bool) {
	late := slices.ContainsFunc(was.Dated, func(g DatedPart) bool { return g.Since.After(r.New) })
	if len(was.Dated) == 1 && was.Dated[0].equal(o.Part) {
		// By the read's own part, so that a reader can let go of the history it
		// decoded.
		return whole(r.capped(was.Dated[0].Since), o.Part), true
	}
	held := 0.0
	for _, g := range was.Dated {
		held += g.size()
	}
	if held > maxAtoms || o.Part.size() > maxAtoms {
		return whole(r.New, o.Part), false
	}

	dates := map[Atom]Date{}
	for _, g := range was.Dated {
		for _, a := range g.atoms(was.Ref) {
			dates[a] = g.Since
		}
	}
	had, has := len(dates), 0
	same = true
	done := Date{By: "done"} // of an atom already in a group
	groups := map[Date][]Atom{}
	for _, a := range o.Part.atoms(o.Ref) {
		since, ok := dates[a]
		if since == done {
			continue
		}
		dates[a] = done
		has++
		if !ok {
			since, same = r.New, false
		}
		since = r.capped(since)
		groups[since] = append(groups[since], a)
	}
	same = same && has == had
	if len(groups) > 1 && same && !late {
		return was.Dated, true
	}
	for since, atoms := range groups {
		if len(groups) == 1 {
			return whole(since, o.Part), same
		}
		dated = append(dated, DatedPart{Since: since, Part: partOf(atoms)})
	}
	slices.SortFunc(dated, func(a, b DatedPart) int {
		switch {
		case a.Since.After(b.Since):
			return 1
		case b.Since.After(a.Since):
			return -1
		}
		return cmp.Compare(a.Since.By, b.Since.By)
	})
	return dated, same
}

func (p Part) equal(o Part) bool {
	return slices.EqualFunc(p.Rules, o.Rules, RulesEqual) && slices.Equal(p.Subjects, o.Subjects)
}

// size is how many atoms p expands to. A product of four lists can pass what an
// int holds.
func (p Part) size() float64 {
	n := float64(len(p.Subjects))
	for _, r := range p.Rules {
		resources := float64(len(r.APIGroups)) * float64(len(r.Resources)) * float64(max(1, len(r.ResourceNames)))
		n += float64(len(r.Verbs)) * (float64(len(r.NonResourceURLs)) + resources)
	}
	return n
}

// atoms expands what p grants in the object ref. One that p gives twice is
// there twice.
func (p Part) atoms(ref ObjectRef) []Atom {
	var out []Atom
	for _, r := range p.Rules {
		for _, v := range r.Verbs {
			for _, u := range r.NonResourceURLs {
				out = append(out, URLAtom{Verb: v, NonResourceURL: u})
			}
			for _, g := range r.APIGroups {
				for _, res := range r.Resources {
					if len(r.ResourceNames) == 0 {
						out = append(out, ResourceAtom{Verb: v, APIGroup: g, Resource: res})
					}
					for _, n := range r.ResourceNames {
						out = append(out, ResourceAtom{Verb: v, APIGroup: g, Resource: res, Named: true, Name: n})
					}
				}
			}
		}
	}
	for _, bs := range p.Subjects {
		if s, ok := bindingSubject(bs, ref); ok {
			out = append(out, s)
		}
	}
	return out
}

// grants reports whether a is one of p.atoms(ref).
func (p Part) grants(ref ObjectRef, a Atom) bool {
	switch a := a.(type) {
	case ResourceAtom:
		return slices.ContainsFunc(p.Rules, func(r rbacv1.PolicyRule) bool {
			return slices.Contains(r.Verbs, a.Verb) && slices.Contains(r.APIGroups, a.APIGroup) && slices.Contains(r.Resources, a.Resource) &&
				a.Named == (len(r.ResourceNames) > 0) && (!a.Named || slices.Contains(r.ResourceNames, a.Name))
		})
	case URLAtom:
		return slices.ContainsFunc(p.Rules, func(r rbacv1.PolicyRule) bool {
			return slices.Contains(r.Verbs, a.Verb) && slices.Contains(r.NonResourceURLs, a.NonResourceURL)
		})
	case Subject:
		return slices.ContainsFunc(p.Subjects, func(bs rbacv1.Subject) bool {
			s, ok := bindingSubject(bs, ref)
			return ok && s == a
		})
	}
	return false
}

// partOf writes distinct atoms as few rules, or as subjects.
func partOf(atoms []Atom) Part {
	var p Part
	for _, a := range atoms {
		switch a := a.(type) {
		case ResourceAtom:
			r := rbacv1.PolicyRule{Verbs: []string{a.Verb}, APIGroups: []string{a.APIGroup}, Resources: []string{a.Resource}}
			if a.Named {
				r.ResourceNames = []string{a.Name}
			}
			p.Rules = append(p.Rules, r)
		case URLAtom:
			p.Rules = append(p.Rules, rbacv1.PolicyRule{Verbs: []string{a.Verb}, NonResourceURLs: []string{a.NonResourceURL}})
		case Subject:
			p.Subjects = append(p.Subjects, a.BindingSubject())
		}
	}
	p.Rules = MergeRules(p.Rules)
	return p
}

// MergeRules writes rules as fewer ones that grant exactly what they did:
// first those that differ in their verbs alone become one, then those that
// differ in another list alone. A list that it merges comes out sorted.
func MergeRules(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	for _, list := range []func(*rbacv1.PolicyRule) *[]string{
		func(r *rbacv1.PolicyRule) *[]string { return &r.Verbs },
		func(r *rbacv1.PolicyRule) *[]string { return &r.Resources },
		func(r *rbacv1.PolicyRule) *[]string { return &r.APIGroups },
		func(r *rbacv1.PolicyRule) *[]string { return &r.ResourceNames },
		func(r *rbacv1.PolicyRule) *[]string { return &r.NonResourceURLs },
	} {
		rules = mergeRules(rules, list)
	}
	return rules
}

// mergeRules merges the rules that differ in one list alone. A rule is the
// product of its lists, so the merged rule grants exactly what they did. A
// rule in which that list is empty has another meaning and is not merged.
func mergeRules(rules []rbacv1.PolicyRule, list func(*rbacv1.PolicyRule) *[]string) []rbacv1.PolicyRule {
	var out []rbacv1.PolicyRule
	at := map[string]int{}
	for _, r := range rules {
		values := *list(&r)
		if len(values) == 0 {
			out = append(out, r)
			continue
		}
		*list(&r) = nil
		k := ruleKey(r)
		i, ok := at[k]
		if !ok {
			i, at[k] = len(out), len(out)
			out = append(out, r)
		}
		into := list(&out[i])
		*into = append(*into, values...)
	}
	for i := range out {
		slices.Sort(*list(&out[i]))
	}
	return out
}

// ruleKey is equal for two rules only when their lists are: a rule can hold
// any byte, so each value goes with its length.
func ruleKey(r rbacv1.PolicyRule) string {
	var b []byte
	for _, l := range [][]string{r.Verbs, r.APIGroups, r.Resources, r.ResourceNames, r.NonResourceURLs} {
		b = append(strconv.AppendInt(b, int64(len(l)), 10), ';')
		for _, s := range l {
			b = append(strconv.AppendInt(b, int64(len(s)), 10), ':')
			b = append(b, s...)
		}
	}
	return string(b)
}

package analyze

import (
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Dating is what the dates of a cluster's grants rest on, as its history
// tells. The zero Dating is of a cluster without one.
type Dating struct {
	// From and Unbroken are the history's. What was granted before From, and
	// through a stretch that ended at Unbroken, is known from what the objects
	// tell of themselves.
	From, Unbroken rbac.Date
	// Gap is the history's. It is 0 when the age of the history is not known.
	Gap time.Duration
}

// InsideWindow reports whether what d dates may have been granted for only
// part of w. An object's own time is a whole second and the write may be later
// in it, so it counts as the end of that second.
func InsideWindow(d rbac.Date, w rbac.Window) bool {
	at := d.At
	if d.By == rbac.ByOwn {
		at = at.Add(time.Second)
	}
	return d.At.IsZero() || !at.Before(w.Start)
}

// lifetime is what a role or a binding tells of how long it has granted what
// it grants now.
type lifetime struct {
	rbac.ObjectHistory
	// part is what of the object grants something: the rules of a role, or
	// the subjects of a binding.
	part    string
	created time.Time
	// tracked is set when the object has managedFields.
	tracked bool
}

// claim is why a permission's absence from the log proves little: it was
// granted for only part of the time the window vouches for. The zero claim is
// that it was granted for all of it.
type claim struct {
	why string
	// since is the date inside the window.
	since rbac.Date
	// at is the time that why gives. It is zero when why gives none.
	at time.Time
	// undated is set when why is that Kubernetes does not date the object,
	// which waiting does not cure.
	undated bool
}

// rank orders two claims by which gives the reason: nothing, an object that
// Kubernetes does not date, a change at a known time, and one that no
// collector has read yet.
func (c claim) rank() int {
	switch {
	case c.why == "":
		return 0
	case c.undated:
		return 1
	case !c.at.IsZero():
		return 2
	}
	return 3
}

// and joins two claims about one permission. The reason is that of the later
// change, c's when both are as late, and the date is the later one.
func (c claim) and(o claim) claim {
	if o.why == "" {
		return c
	}
	if c.why == "" {
		return o
	}
	out := c
	if a, b := c.rank(), o.rank(); b > a || b == a && o.at.After(c.at) {
		out = o
	}
	out.since = c.since
	if o.since.After(c.since) {
		out.since = o.since
	}
	return out
}

// dating makes the claims about the grants of one snapshot.
type dating struct {
	w       rbac.Window
	dates   rbac.History
	objects map[rbac.ObjectRef]lifetime
	// subjects and rules are the claims made so far: a binding says the same of
	// its subject for every rule, and a role of its rule for every binding.
	subjects map[holding]claim
	rules    map[rbac.RuleRef][]claim
	births   map[rbac.Subject]time.Time
}

func newDating(s rbac.Snapshot, w rbac.Window, dates *rbac.History) *dating {
	if dates == nil {
		own := rbac.OwnDates(s)
		dates = &own
	}
	d := &dating{w: w, dates: *dates, objects: make(map[rbac.ObjectRef]lifetime, len(dates.Objects)),
		subjects: map[holding]claim{}, rules: map[rbac.RuleRef][]claim{}, births: make(map[rbac.Subject]time.Time, len(dates.Births))}
	for _, o := range dates.Objects {
		d.objects[o.Ref] = lifetime{ObjectHistory: o}
	}
	for _, b := range dates.Births {
		d.births[rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: b.Namespace, Name: b.Name}] = b.At
	}
	return d
}

// object adds what the snapshot tells of ref beside its dates.
func (d *dating) object(ref rbac.ObjectRef, m *metav1.ObjectMeta, part string) {
	l := d.objects[ref]
	l.Ref, l.part, l.created, l.tracked = ref, part, m.CreationTimestamp.UTC(), len(m.ManagedFields) > 0
	d.objects[ref] = l
}

// kept reports whether a collector keeps a history of the cluster.
func (d *dating) kept() bool { return d.dates.From.By != rbac.ByNone }

func (d *dating) rests() Dating {
	if !d.kept() {
		return Dating{}
	}
	return Dating{From: d.dates.From, Unbroken: d.dates.Unbroken, Gap: d.dates.Gap}
}

// inside reports whether a claim is due for the date. A window with no start
// vouches for no time.
func (d *dating) inside(at rbac.Date) bool { return !d.w.Start.IsZero() && InsideWindow(at, d.w) }

func (d *dating) span(at time.Time) string {
	return Short(max(d.w.End.Sub(at), 0)) + " of the " + Short(d.w.End.Sub(d.w.Start)) + " window"
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// creation claims what the creation of l says of all it grants.
func (d *dating) creation(l lifetime) claim {
	born := rbac.Date{At: l.created, By: rbac.ByOwn}
	if l.created.IsZero() || !d.inside(born) {
		return claim{}
	}
	return claim{since: born, at: l.created, why: l.Ref.String() + " was created at " + stamp(l.created) + ", so it existed for only " + d.span(l.created)}
}

// birth claims what the log's record of the creation of s says of all it
// holds. Without a record it claims nothing: the log may have missed it.
func (d *dating) birth(s rbac.Subject) claim {
	sa := s.Requester()
	born, ok := d.births[sa]
	since := rbac.Date{At: born, By: rbac.ByLog}
	if !ok || !d.inside(since) {
		return claim{}
	}
	return claim{since: since, at: born, why: string(sa.Kind) + " " + sa.Namespace + "/" + sa.Name + " was created at " + stamp(born) +
		", so it existed for only " + d.span(born)}
}

// partial reports whether a date of l is of some of its atoms alone: a
// collector's read, or the reader's right after one, found them new and dated
// the object's other atoms by themselves.
func (d *dating) partial(l lifetime, since rbac.Date) bool {
	switch since.By {
	case rbac.ByRead:
		return l.Own.Known || since != d.dates.From
	case rbac.ByReader:
		return d.dates.Unbroken.By != rbac.ByReader
	}
	return false
}

// phrase is how a reason names what is dated by itself: a subject of a
// binding, or one or many permissions of a role.
type phrase struct {
	what          string
	many, subject bool
}

func (p phrase) pick(one, many string) string {
	if p.many {
		return many
	}
	return one
}

// claim makes the claim of a group of l's dates, whose atoms p names. first is
// set for the oldest group, which the object's creation dates as well.
func (d *dating) claim(l lifetime, since rbac.Date, first bool, p phrase) claim {
	created := d.creation(l)
	if !d.inside(since) {
		return created
	}
	c := claim{since: since, at: since.At}
	ref := l.Ref.String()
	const only = ", so this grant may have existed for only "
	// Without a time of its own the object may be as it was.
	changed := " changed"
	if !l.Own.Known {
		changed = " may have changed"
	}
	switch since.By {
	case rbac.ByUnread:
		c.why = ref + changed + " while no collector read this cluster's RBAC, and was read again at " + stamp(c.at) + only + d.span(c.at)
	case rbac.ByRead:
		if !d.partial(l, since) {
			c.why = ref + " was first read at " + stamp(c.at) + ", and has no time for its " + l.part + " in managedFields" + only + d.span(c.at)
			break
		}
		held := p.pick("it was held", "they were held")
		if p.subject {
			held = "it held this grant"
		}
		c.why = p.what + p.pick(" was", " were") + " first read in " + ref + " at " + stamp(c.at) + ", so " + held + " for only " + d.span(c.at)
	case rbac.ByReader:
		switch gap := d.dates.Gap; {
		case d.partial(l, since):
			c.why = p.what + p.pick(" is", " are") + " in " + ref + " since the collector's last read, so " + p.pick("it is", "they are") + " too new to judge"
		case gap > 0:
			c.why = ref + changed + " after the collector's last read, which is longer ago than " + AtLeast(gap) + ", so this grant is too new to judge"
		default:
			c.why = ref + changed + " after the collector's last read, so this grant is too new to judge"
		}
	default:
		if last := l.Own.Changed; since.By == rbac.ByNone && !last.IsZero() && d.inside(rbac.Date{At: last, By: rbac.ByOwn}) {
			c.at = last
		}
		switch {
		case !c.at.IsZero() && !c.at.After(l.created):
			c.why = created.why
		case !c.at.IsZero():
			c.why = ref + " last changed at " + stamp(c.at) + ", maybe in its " + l.part + only + d.span(c.at)
		case l.tracked:
			c.undated, c.why = true, ref+" has no time for its "+l.part+" in managedFields, so a change of them inside the window would not show"
		default:
			c.undated, c.why = true, ref+" has no managedFields, so a change of its "+l.part+" inside the window would not show"
		}
		return created.and(c)
	}
	// The creation is exact, and it is why the next read found the object new.
	if first && created.why != "" && (since.By == rbac.ByReader || since.By == rbac.ByRead && since.At.Sub(l.created) <= d.dates.Gap) {
		c.why, c.at = created.why, created.at
	}
	return created.and(c)
}

// dated is since when l grants the atoms of group i. What the history lacks has
// no date.
func (l lifetime) dated(i int) rbac.Date {
	if i < 0 || i >= len(l.Dated) {
		return rbac.Date{By: rbac.ByNone}
	}
	return l.Dated[i].Since
}

// subject claims what g's binding, and the log, say of its subject.
func (d *dating) subject(g rbac.Grant) claim {
	k := holding{g.Binding, g.Subject}
	c, ok := d.subjects[k]
	if ok {
		return c
	}
	l, i := d.objects[g.Binding], 0
	if len(l.Dated) > 1 {
		i = l.Find(g.Subject)
	}
	name := g.Subject.Name
	if g.Subject.Namespace != "" {
		name = g.Subject.Namespace + "/" + name
	}
	c = d.claim(l, l.dated(i), i == 0, phrase{what: string(g.Subject.Kind) + " " + name, subject: true}).and(d.birth(g.Subject))
	d.subjects[k] = c
	return c
}

// role claims what g's role says of all it grants.
func (d *dating) role(g rbac.Grant) claim {
	l := d.objects[g.Role]
	if since := l.dated(0); !d.partial(l, since) {
		return d.claim(l, since, true, phrase{})
	}
	return d.creation(l)
}

// rule claims what g's role says of each tuple of its rule, by the latest of
// the tuple's atoms. It is nil when it claims nothing.
func (d *dating) rule(g rbac.Grant, tuples []tuple) []claim {
	ref := g.RuleRef()
	out, ok := d.rules[ref]
	if ok {
		return out
	}
	l := d.objects[g.Role]
	if d.creation(l).why == "" && len(l.Dated) > 0 && !slices.ContainsFunc(l.Dated, func(g rbac.DatedPart) bool { return d.inside(g.Since) }) {
		d.rules[ref] = nil
		return nil
	}
	groups := make([]int, len(tuples))
	names := map[int][]string{}
	for ti, t := range tuples {
		i, atoms := l.latest(t.atoms(g.Rule.ResourceNames))
		groups[ti] = i
		if d.partial(l, l.dated(i)) {
			for _, a := range atoms {
				names[i] = append(names[i], atomText(a))
			}
		}
	}
	// The tuples of one date share one reason, so the grant's own says it once.
	claims := map[int]claim{}
	out = make([]claim, len(tuples))
	for ti, i := range groups {
		c, ok := claims[i]
		if !ok {
			c = d.claim(l, l.dated(i), i == 0, phrase{what: listed(names[i]), many: len(names[i]) > 1})
			claims[i] = c
		}
		out[ti] = c
	}
	d.rules[ref] = out
	return out
}

// latest returns the group of the latest of atoms, and those of them in it.
func (l lifetime) latest(atoms []rbac.Atom) (group int, in []rbac.Atom) {
	if len(l.Dated) == 1 {
		return 0, atoms
	}
	for _, a := range atoms {
		switch i := l.Find(a); {
		case i < 0: // it has no date, and that is later than any
			return i, []rbac.Atom{a}
		case i > group || in == nil:
			group, in = i, []rbac.Atom{a}
		case i == group:
			in = append(in, a)
		}
	}
	return group, in
}

// atoms are what t grants through a rule with resourceNames names.
func (t tuple) atoms(names []string) []rbac.Atom {
	if t.url != "" {
		return []rbac.Atom{rbac.URLAtom{Verb: t.verb, NonResourceURL: t.url}}
	}
	a := rbac.ResourceAtom{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource}
	if len(names) == 0 {
		return []rbac.Atom{a}
	}
	out := make([]rbac.Atom, len(names))
	for i, n := range names {
		a.Named, a.Name = true, n
		out[i] = a
	}
	return out
}

// atomText names an atom of a role as "list deployments.apps".
func atomText(a rbac.Atom) string {
	quoted := func(s string) string {
		if strings.ContainsAny(s, ",; ") {
			return strconv.Quote(s)
		}
		return s
	}
	switch a := a.(type) {
	case rbac.URLAtom:
		return quoted(a.Verb) + " " + quoted(a.NonResourceURL)
	case rbac.ResourceAtom:
		s := quoted(a.Verb) + " " + quoted(a.Resource)
		if a.APIGroup != "" {
			s = quoted(a.Verb) + " " + quoted(a.Resource+"."+a.APIGroup)
		}
		if a.Named {
			s += " " + strconv.Quote(a.Name)
		}
		return s
	}
	return ""
}

// listed writes the first few of names, and says how many more there are.
func listed(names []string) string {
	const shown = 3
	switch n := len(names); {
	case n == 0:
		return ""
	case n == 1:
		return names[0]
	case n > shown:
		return strings.Join(names[:shown], ", ") + " and " + strconv.Itoa(n-shown) + " more"
	default:
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
}

package analyze

import (
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// lifetime is what a role or a binding tells of how long it has granted what
// it grants now.
type lifetime struct {
	// part is what of the object grants something: the rules of a role, or
	// the subjects of a binding.
	part    string
	created time.Time
	// tracked is set when the object has managedFields.
	tracked bool
	// changed is when the object last changed, as far as it tells, and since
	// the date of all it grants, which has no time when changed says nothing
	// about part.
	changed time.Time
	since   rbac.Date
}

// addDates sets the changed and since of every lifetime from the one read of s:
// folded into an empty history, it dates each object by its own time.
func addDates(lifetimes map[rbac.ObjectRef]lifetime, s rbac.Snapshot) {
	read := rbac.ReadOf(s, time.Time{}, rbac.Date{By: rbac.ByNone})
	for _, o := range rbac.Fold(rbac.History{}, read, false).Objects {
		l := lifetimes[o.Ref]
		l.changed, l.since = o.Own.Changed, o.Dated[0].Since
		lifetimes[o.Ref] = l
	}
}

// lifetimeReason explains why a grant whose binding or role was created or
// changed inside the window, or may have been, proves little by its absence
// from the log: it existed for only part of the time the window vouches for.
// Of the two, the one that changed last speaks; an undated one speaks when
// neither is known to have changed inside the window, and sets undated.
func lifetimeReason(g rbac.Grant, lifetimes map[rbac.ObjectRef]lifetime, w rbac.Window) (reasons []string, undated bool) {
	if w.Start.IsZero() {
		return nil, false
	}
	ref := g.Binding
	if lifetimes[g.Role].changed.After(lifetimes[ref].changed) {
		ref = g.Role
	}
	l := lifetimes[ref]
	if at := l.changed; at.After(w.Start) {
		span := Short(max(w.End.Sub(at), 0)) + " of the " + Short(w.End.Sub(w.Start)) + " window"
		if !at.After(l.created) {
			return []string{ref.String() + " was created at " + at.UTC().Format(time.RFC3339) + ", so it existed for only " + span}, false
		}
		return []string{ref.String() + " last changed at " + at.UTC().Format(time.RFC3339) + ", maybe in its " + l.part +
			", so this grant may have existed for only " + span}, false
	}
	for _, ref := range []rbac.ObjectRef{g.Binding, g.Role} {
		switch l := lifetimes[ref]; {
		case !l.tracked:
			return []string{ref.String() + " has no managedFields, so a change of its " + l.part + " inside the window would not show"}, true
		case l.since.At.IsZero():
			return []string{ref.String() + " has no time for its " + l.part + " in managedFields, so a change of them inside the window would not show"}, true
		}
	}
	return nil, false
}

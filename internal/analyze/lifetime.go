package analyze

import (
	"encoding/json"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// lifetime is what a role or a binding tells of how long it has granted what
// it grants now. Kubernetes dates neither a rule nor a subject, only the
// object and, in managedFields, the last write of each of its managers.
type lifetime struct {
	// part is what of the object grants something: the rules of a role, or
	// the subjects of a binding, whose roleRef cannot change.
	part    string
	created time.Time
	// written is the latest time in managedFields. The write may have changed
	// a label alone.
	written time.Time
	// tracked is set when the object has managedFields, and dated when an
	// entry that owns part has a time. A change of an undated part leaves no
	// trace: Kubernetes tracks no write of an object whose managedFields were
	// cleared, and a server-side apply that takes over a field without
	// changing it records no time.
	tracked, dated bool
}

func lifetimeOf(m *metav1.ObjectMeta, part string) lifetime {
	l := lifetime{part: part, created: m.CreationTimestamp.Time, tracked: len(m.ManagedFields) > 0}
	for _, e := range m.ManagedFields {
		if e.Time.IsZero() {
			continue
		}
		if e.Time.After(l.written) {
			l.written = e.Time.Time
		}
		l.dated = l.dated || owns(e.FieldsV1, "f:"+part)
	}
	return l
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

// changed is when the object last changed, as far as it tells.
func (l lifetime) changed() time.Time {
	if l.written.After(l.created) {
		return l.written
	}
	return l.created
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
	if lifetimes[g.Role].changed().After(lifetimes[ref].changed()) {
		ref = g.Role
	}
	l := lifetimes[ref]
	if at := l.changed(); at.After(w.Start) {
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
		case !l.dated:
			return []string{ref.String() + " has no time for its " + l.part + " in managedFields, so a change of them inside the window would not show"}, true
		}
	}
	return nil, false
}

package store

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// MergeUsage folds a flushed usage delta into the stored row of its key: the
// counts add, first and last seen widen, the groups of any request are a
// union, and the groups of every request an intersection.
func MergeUsage(stored, delta rbac.Usage) rbac.Usage {
	out := delta
	out.Count += stored.Count
	out.FirstSeen = earliest(delta.FirstSeen, stored.FirstSeen)
	out.LastSeen = latest(delta.LastSeen, stored.LastSeen)
	out.Groups = union(stored.Groups, delta.Groups)
	out.CommonGroups = slices.DeleteFunc(slices.Clone(delta.CommonGroups), func(g string) bool { return !slices.Contains(stored.CommonGroups, g) })
	return out
}

// MergeWindow folds a flushed window delta into the stored window. An
// object-name pattern is never dropped, and its start is the latest start
// either window gives it, and no earlier than the end of a window that lacks
// it: a writer that lacks a pattern stored its requests without their names.
// Gaps of one kind, class and message that touch are joined, so a source may
// report a long silence piece by piece, or report the same piece again after
// a restart. A window that has no cluster identity takes the delta's; Flush
// has refused a delta with another one.
func MergeWindow(stored, delta rbac.Window) rbac.Window {
	out := stored
	out.ClusterUID = cmp.Or(stored.ClusterUID, delta.ClusterUID)
	out.Start = earliest(stored.Start, delta.Start)
	out.End = latest(stored.End, delta.End)
	out.EventsSeen += delta.EventsSeen
	out.EventsCounted += delta.EventsCounted
	out.EventsDenied += delta.EventsDenied
	out.EventsMalformed += delta.EventsMalformed
	out.EventsDuplicate += delta.EventsDuplicate
	out.EventsReceived += delta.EventsReceived
	out.EventsUndecided += delta.EventsUndecided
	out.EventsUnauthenticated += delta.EventsUnauthenticated
	out.WebhookBatches.Received += delta.WebhookBatches.Received
	out.WebhookBatches.Rejected += delta.WebhookBatches.Rejected
	out.WebhookBatches.Throttled += delta.WebhookBatches.Throttled
	out.EventsTruncated += delta.EventsTruncated
	out.Settled = latest(stored.Settled, delta.Settled)
	out.Sources = union(stored.Sources, delta.Sources)
	out.Gaps = joinGaps(append(slices.Clone(stored.Gaps), delta.Gaps...))
	out.Seen = maps.Clone(stored.Seen)
	for class, s := range delta.Seen {
		if old, ok := out.Seen[class]; ok {
			s = rbac.Span{First: earliest(old.First, s.First), Last: latest(old.Last, s.Last)}
		}
		if out.Seen == nil {
			out.Seen = map[string]rbac.Span{}
		}
		out.Seen[class] = s
	}

	out.NamedResources = mergePatterns(stored, delta)
	out.AuditPolicies = mergePolicies(stored.AuditPolicies, delta.AuditPolicies)
	return out
}

// mergePolicies keeps each audit policy once, for the whole stretch any
// writer read events with it.
func mergePolicies(stored, delta []rbac.AuditPolicy) []rbac.AuditPolicy {
	out := slices.Clone(stored)
	for _, p := range delta {
		i := slices.IndexFunc(out, func(o rbac.AuditPolicy) bool { return o.Policy == p.Policy })
		if i < 0 {
			out = append(out, p)
			continue
		}
		out[i].First, out[i].Last = earliest(out[i].First, p.First), latest(out[i].Last, p.Last)
	}
	slices.SortFunc(out, func(a, b rbac.AuditPolicy) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Policy, b.Policy))
	})
	return out
}

// mergePatterns applies MergeWindow's rule for object-name patterns in one
// pass over the two lists, ordered by group and resource.
func mergePatterns(stored, delta rbac.Window) []rbac.NamedResource {
	a, b := ordered(stored.NamedResources), ordered(delta.NamedResources)
	from := func(n rbac.NamedResource, t time.Time) rbac.NamedResource {
		n.Since = latest(n.Since, t)
		return n
	}
	out := slices.Grow([]rbac.NamedResource(nil), len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		switch c := comparePatterns(a[0], b[0]); {
		case c < 0:
			out, a = append(out, from(a[0], delta.End)), a[1:]
		case c > 0:
			out, b = append(out, from(b[0], stored.End)), b[1:]
		default:
			out, a, b = append(out, from(a[0], b[0].Since)), a[1:], b[1:]
		}
	}
	for _, n := range a {
		out = append(out, from(n, delta.End))
	}
	for _, n := range b {
		out = append(out, from(n, stored.End))
	}
	return out
}

// ordered returns the patterns ordered by group and resource, each once at
// the latest of its starts. A list in that order already, as every collector
// sends and MergeWindow stores, is returned as it is.
func ordered(list []rbac.NamedResource) []rbac.NamedResource {
	for i := 1; i < len(list); i++ {
		if comparePatterns(list[i-1], list[i]) >= 0 {
			list = slices.Clone(list)
			slices.SortFunc(list, func(a, b rbac.NamedResource) int { return cmp.Or(comparePatterns(a, b), b.Since.Compare(a.Since)) })
			return slices.CompactFunc(list, func(a, b rbac.NamedResource) bool { return comparePatterns(a, b) == 0 })
		}
	}
	return list
}

func comparePatterns(a, b rbac.NamedResource) int {
	if c := cmp.Compare(a.APIGroup, b.APIGroup); c != 0 {
		return c
	}
	return cmp.Compare(a.Resource, b.Resource)
}

// joinGaps returns one list for one set of gaps, in whatever order they come.
// It drops a gap that is already there, joins gaps of one kind (quiet or
// not), class and message whose start and end are known and that overlap or
// touch, and orders the result by start, end, class, message and kind. A gap
// with an unknown start or end is kept as it is.
func joinGaps(gaps []rbac.Gap) []rbac.Gap {
	if len(gaps) < 2 {
		return gaps
	}
	// The order is total, so a stable sort is not needed for one result; it
	// is used because it is faster on the nearly sorted list a window holds.
	slices.SortStableFunc(gaps, func(a, b rbac.Gap) int {
		if c := cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.Msg, b.Msg), compareBool(a.Quiet, b.Quiet)); c != 0 {
			return c
		}
		return compareGaps(a, b)
	})
	gaps = slices.CompactFunc(gaps, func(a, b rbac.Gap) bool { return compareGaps(a, b) == 0 })
	out := gaps[:0]
	last := -1 // the last gap in out whose start and end are known
	for _, g := range gaps {
		if g.From.IsZero() || g.To.IsZero() {
			out = append(out, g)
			continue
		}
		if last >= 0 {
			if l := &out[last]; g.Class == l.Class && g.Msg == l.Msg && g.Quiet == l.Quiet && !g.From.After(l.To) {
				l.To = latest(l.To, g.To)
				continue
			}
		}
		out = append(out, g)
		last = len(out) - 1
	}
	slices.SortStableFunc(out, compareGaps)
	return out
}

// compareGaps orders gaps by start, end, class, message and kind. It returns
// at the first difference, since cmp.Or would compare every field.
func compareGaps(a, b rbac.Gap) int {
	if c := a.From.Compare(b.From); c != 0 {
		return c
	}
	if c := a.To.Compare(b.To); c != 0 {
		return c
	}
	return cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.Msg, b.Msg), compareBool(a.Quiet, b.Quiet))
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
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

func union(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

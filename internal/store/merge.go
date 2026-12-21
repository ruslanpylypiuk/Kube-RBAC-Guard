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

// MergeWindow folds a flushed window delta into the stored window. Object-name
// patterns follow the newest flush, each keeping the later of its two start
// times, so a pattern the collector stopped recording is never reported as
// recorded for the whole window. Gaps of one kind, class and message that
// touch are joined, so a source may report a long silence piece by piece, or
// report the same piece again after a restart. A window that has no cluster
// identity takes the delta's; Flush has refused a delta with another one.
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

	since := map[[2]string]time.Time{}
	for _, n := range stored.NamedResources {
		since[[2]string{n.APIGroup, n.Resource}] = n.Since
	}
	out.NamedResources = nil
	for _, n := range delta.NamedResources {
		if old, ok := since[[2]string{n.APIGroup, n.Resource}]; ok && old.After(n.Since) {
			n.Since = old
		}
		out.NamedResources = append(out.NamedResources, n)
	}
	return out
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

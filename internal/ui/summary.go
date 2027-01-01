package ui

import (
	"context"
	"slices"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Summary counts a cluster's default view as the page does when it opens on
// it: at View.DefaultIdle, with the identities marked System hidden.
type Summary struct {
	// Idle is the view's threshold, empty for the whole window, and Covered
	// how much of it the audit log covered, in seconds.
	Idle    string `json:"idle"`
	Covered int64  `json:"covered"`
	// Removals is nil for a held view: it proposes nothing, so no number of
	// it may read as something to remove, or as nothing left to.
	Removals *Removals `json:"removals,omitempty"`
	// Dangerous are the dangerous grants to remove, narrow or review, and
	// Critical those of that level. Excepted are the ones an exception keeps,
	// in neither count.
	Dangerous int `json:"dangerous"`
	Critical  int `json:"critical"`
	Excepted  int `json:"excepted"`
}

// Removals are what a view proposes to remove.
type Removals struct {
	// Unused are the permissions that can be removed, of Total granted.
	Unused int `json:"unused"`
	Total  int `json:"total"`
	// Candidates are the identities that hold an unused one.
	Candidates int `json:"candidates"`
}

// summary counts v. web/model.js counts the same for the header and the
// rings, for either position of the page's switch; a test holds the two equal.
func (v View) summary() *Summary {
	out := &Summary{Idle: v.DefaultIdle, Covered: v.Coverage.Covered}
	hidden := map[rbac.Subject]bool{}
	var r Removals
	for _, s := range v.Report.Subjects {
		if s.System {
			hidden[s.Subject] = true
			continue
		}
		before := r.Unused
		for _, b := range s.Bindings {
			for _, rule := range b.Rules {
				r.Total += len(rule.Permissions)
				for _, p := range rule.Permissions {
					// Out of reach only when Kubernetes manages both: a binding it
					// manages alone stays, and its role can still be narrowed
					if p.Verdict == rbac.Unused && (!b.Managed.Binding || !b.Managed.Role) {
						r.Unused++
					}
				}
			}
		}
		if r.Unused > before {
			r.Candidates++
		}
	}
	if v.Held == nil {
		out.Removals = &r
	}
	for _, row := range slices.Concat(v.Report.Risks.Remove, v.Report.Risks.Narrow, v.Report.Risks.Review) {
		// what everyone holds is never hidden
		if hidden[row.Subject] && !row.Everyone {
			continue
		}
		out.Dangerous++
		if row.Level == rbac.Critical {
			out.Critical++
		}
	}
	for _, row := range v.Report.Risks.Kept {
		if !hidden[row.Subject] || row.Everyone {
			out.Excepted++
		}
	}
	return out
}

// count is what a list of clusters says of a cluster's view: its summary, or
// why there is nothing to count.
type count struct {
	summary *Summary
	noView  string
}

func (v View) count() count {
	switch {
	case v.Unusable != "":
		return count{noView: "No request was credited: " + v.Unusable}
	case v.Report.Window.EventsCounted == 0 || len(v.Report.Subjects) == 0:
		return count{noView: "No request is stored yet."}
	}
	return count{summary: v.summary()}
}

// counted is a cluster's count, and what tells whether that still holds. It
// keeps none of the inputs it was counted from.
type counted struct {
	count
	// held is set when the view counted proposes nothing.
	held bool
	// at is the date of the inputs, since when their RBAC was read by this
	// server's clock, and gen how many exception writes they include.
	at, since time.Time
	gen       uint64
	expires   time.Time
}

// addSummaries gives each cluster the summary it has, and says whether any is
// missing or out of date. Those are then counted in the background, unless
// that is under way. One that is only out of date is given meanwhile. One
// that no longer holds is not: the cluster became held or recovered since,
// an exception was written, or its RBAC has passed MaxRBACAge.
func (f *Fleet) addSummaries(clusters []Cluster, now time.Time) (due bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for i := range clusters {
		c := &clusters[i]
		if c.RBACCheckedAt.IsZero() {
			continue
		}
		k, ok := f.counts[c.Name]
		held := c.Held != nil
		ok = ok && k.gen >= f.exceptions[c.Name].written() &&
			(k.summary == nil || k.held == held && (held || !f.staleSince(k.since, now)))
		if ok {
			c.Summary, c.NoView = k.summary, k.noView
		}
		if !ok || !now.Before(k.expires) || f.readSince(c.Name, k.at) {
			names = append(names, c.Name)
		}
	}
	if len(names) > 0 && !f.counting {
		f.counting = true
		held := map[string]bool{}
		for _, c := range clusters {
			held[c.Name] = c.Held != nil
		}
		f.bg.Go(func() { f.count(names, held) })
	}
	return len(names) > 0
}

// readSince says a cluster in memory shows other inputs than those of at. A
// read that found nothing changed keeps their date. f.mu is held.
func (f *Fleet) readSince(name string, at time.Time) bool {
	i := slices.IndexFunc(f.open, func(c openCluster) bool { return c.Cluster == name })
	if i < 0 {
		return false
	}
	s := f.open[i].Server
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur != nil && s.cur.err == nil && !s.cur.in.At.Equal(at)
}

// count counts the clusters one at a time, so no more than one is read into
// memory beside those that have a place there.
func (f *Fleet) count(names []string, held map[string]bool) {
	for _, name := range names {
		k := f.countOne(name, held[name])
		f.mu.Lock()
		if f.counts == nil {
			f.counts = map[string]counted{}
		}
		f.counts[name] = k
		f.mu.Unlock()
	}
	f.mu.Lock()
	f.counting = false
	f.mu.Unlock()
}

// countOne counts a cluster that the list calls held or not. One in memory is
// counted with its default view, which the page opens next, and keeps its place
// in the order; any other is read for this alone, and takes no place.
func (f *Fleet) countOne(name string, held bool) counted {
	f.mu.Lock()
	var s *Server
	i := slices.IndexFunc(f.open, func(c openCluster) bool { return c.Cluster == name })
	if i >= 0 {
		s = f.open[i].Server
	} else {
		s = f.server(name)
	}
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	cur, err := s.current(ctx)
	if err == nil && cur.in.Window.EventsCounted > 0 && (s.held(cur, s.Now()) != nil) != held {
		// read before the store changed to what the list saw
		cur, err = s.wait(ctx, "read", s.read)
	}
	now := s.Now()
	var h *Held
	var n count
	if err == nil {
		h = s.held(cur, now)
		if preset := defaultIdle(cur.in.Window); i >= 0 {
			var d derived
			// loadTimeout is for the read, not for this
			if d, err = s.derive(context.Background(), cur, preset, h); err == nil {
				n = *d.count
			}
		} else {
			n = cur.in.view(idlePresets[preset], h).count()
		}
	}
	if err != nil {
		return counted{count: count{noView: failure(err)}, expires: now.Add(retry)}
	}
	k := counted{count: n, at: cur.in.At, since: cur.since, gen: cur.gen, held: h != nil, expires: now.Add(f.Refresh)}
	if n.summary == nil {
		k.expires = now.Add(retry)
	}
	return k
}

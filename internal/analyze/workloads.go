package analyze

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// doubts say what the cluster's workloads tell of the window. They are keyed
// by ServiceAccount, and reasons by the groups of one as well.
type doubts struct {
	// reasons say why what a subject did not use in the window may be needed
	// all the same: a workload that runs as it did not run.
	reasons map[rbac.Subject]string
	// notes say what the window lacks of a subject whose verdicts stand.
	notes map[rbac.Subject]string
	// unlisted is what Unlisted says of the workloads.
	unlisted string
}

// newDoubts judges the workloads by w. What was not listed is not in them, and
// takes no doubt away.
func newDoubts(workloads rbac.Workloads, w rbac.Window) doubts {
	d := doubts{reasons: map[rbac.Subject]string{}, notes: map[rbac.Subject]string{}, unlisted: Unlisted(workloads)}
	accounts := map[rbac.Subject][]rbac.Workload{}
	for _, l := range workloads.Items {
		if l.ServiceAccount != "" { // a static pod has none
			accounts[l.Account()] = append(accounts[l.Account()], l)
		}
	}
	pauses := map[string]time.Duration{} // of each schedule; 0 when it has none
	members := map[rbac.Subject][]string{}
	for _, sa := range slices.SortedFunc(maps.Keys(accounts), rbac.CompareSubjects) {
		of := accounts[sa]
		slices.SortFunc(of, func(a, b rbac.Workload) int { return cmp.Compare(a.String(), b.String()) })
		why := idleReason(of, w, pauses, workloads.PodsRead())
		if why == "" {
			if n := workloadNote(of, w); n != "" {
				d.notes[sa] = n
			}
			continue
		}
		d.reasons[sa] = "its " + why
		for _, g := range everGroups(sa) {
			group := rbac.Subject{Kind: rbac.KindGroup, Name: g}
			members[group] = append(members[group], "its member ServiceAccount "+sa.Namespace+"/"+sa.Name+" may need it: its "+why)
		}
	}
	for g, whys := range members {
		d.reasons[g] = whys[0] + more(len(whys)-1, "more member like it", "more members like it")
	}
	return d
}

// of returns why the window cannot vouch for what s holds, or "".
func (d doubts) of(s rbac.Subject) []string {
	if why := d.reasons[s.Requester()]; why != "" {
		return []string{why}
	}
	return nil
}

func (d doubts) note(s rbac.Subject) string { return d.notes[s.Requester()] }

func more(n int, one, many string) string {
	switch {
	case n <= 0:
		return ""
	case n == 1:
		return " (and 1 " + one + ")"
	}
	return " (and " + strconv.Itoa(n) + " " + many + ")"
}

// idleReason says which of the workloads of one ServiceAccount the window
// does not show at work: one that runs from time to time and did not, or
// every one there is, scaled to zero. Unless the pods were read, one that has
// only pods may run beside those. It has no "; ", which joins reasons.
func idleReason(workloads []rbac.Workload, w rbac.Window, pauses map[string]time.Duration, podsRead bool) string {
	var whys []string
	var zero []rbac.Workload
	for _, l := range workloads {
		if why := pausedReason(l, w, pauses); why != "" {
			whys = append(whys, why)
		} else if scaledToZero(l) {
			zero = append(zero, l)
		}
	}
	only := "only workload"
	if !podsRead {
		only = "only listed workload"
	}
	switch {
	case len(whys) > 0:
		return whys[0] + more(len(whys)-1, "more workload like it", "more workloads like it")
	case len(zero) == 0 || slices.ContainsFunc(workloads, atWork):
		return ""
	case len(zero) == 1:
		return only + ", " + zero[0].String() + ", is scaled to zero"
	}
	return only + "s are scaled to zero: " + zero[0].String() + more(len(zero)-1, "more", "more")
}

func scaledToZero(l rbac.Workload) bool { return l.Replicas != nil && *l.Replicas == 0 }

// atWork reports whether l runs now, or will by itself.
func atWork(l rbac.Workload) bool {
	return !scaledToZero(l) && (!l.Started.IsZero() || l.Schedule != "" || l.Replicas != nil)
}

// pausedReason says why the window may not show what a run of l needs, for a
// workload that runs from time to time.
func pausedReason(l rbac.Workload, w rbac.Window, pauses map[string]time.Duration) string {
	if l.Schedule == "" {
		if l.Suspended {
			return l.String() + " is suspended, so what it needs may not be in the window"
		}
		return ""
	}
	longest, ok := pauses[l.Schedule]
	if !ok {
		longest, _ = pause(l.Schedule)
		pauses[l.Schedule] = longest
	}
	last := "it never ran"
	if !l.LastRun.IsZero() {
		last = "it last ran at " + stamp(l.LastRun)
	}
	span := w.End.Sub(w.Start)
	switch ran := ranIn(l, longest, w); {
	case !ran && l.Suspended:
		return l.String() + " did not run in the window and is suspended: " + last
	case l.Suspended:
		return l.String() + " is suspended, so what its next run needs may not be in the window"
	case longest == 0:
		return l.String() + " has a schedule that cannot be read or never comes, " + strconv.Quote(l.Schedule) + ", so the window may not show what a run needs"
	case longest > span:
		return l.String() + " runs less often than the window: up to " + Short(longest) + " pass between two runs, and the window is " + Short(span)
	case !ran:
		return l.String() + " did not run in the window: " + last
	}
	return ""
}

// ranIn reports whether the log covered the start of some run of l. Only the
// last run is known. When it is in a stretch that was not read, or after the
// window's end, an earlier one is in any stretch as long as longest that l
// existed for.
func ranIn(l rbac.Workload, longest time.Duration, w rbac.Window) bool {
	return slices.ContainsFunc(w.Covered(), func(s rbac.Span) bool {
		if !l.LastRun.Before(s.First) && l.LastRun.Before(s.Last) {
			return true
		}
		from, to := s.First, s.Last
		if l.Created.After(from) {
			from = l.Created
		}
		if l.LastRun.Before(to) {
			to = l.LastRun
		}
		return longest > 0 && to.Sub(from) >= longest
	})
}

// workloadNote says what the window lacks of a ServiceAccount whose verdicts
// stand: the start of pods that started before it, and the workloads scaled to
// zero beside one that runs.
func workloadNote(workloads []rbac.Workload, w rbac.Window) string {
	var early, zero []rbac.Workload
	for _, l := range workloads {
		switch {
		case scaledToZero(l):
			zero = append(zero, l)
		// The pods of a CronJob start at every run.
		case l.Kind != "CronJob" && !l.Started.IsZero() && l.Started.Before(w.Start):
			early = append(early, l)
		}
	}
	var parts []string
	if n := len(early); n > 0 {
		what := "the pods of its "
		if early[0].Kind == "Pod" {
			what = "its "
		}
		parts = append(parts, what+early[0].String()+more(n-1, "more workload", "more workloads")+
			" started before the window, so startup-only calls are not in the window; restart before acting")
	}
	if n := len(zero); n > 0 {
		parts = append(parts, "its "+zero[0].String()+more(n-1, "more workload", "more workloads")+
			" is scaled to zero, so what it alone needs may not be in the window")
	}
	return strings.Join(parts, ". ")
}

// Unlisted says which workloads nobody listed, and what can read Unused
// because of it, or goes without its note. It is empty when every kind was.
func Unlisted(workloads rbac.Workloads) string {
	what, cure := "", ""
	kinds := workloads.Unlisted
	switch {
	case !workloads.Read:
		kinds = rbac.WorkloadKinds
		what = "The cluster's workloads were not read"
		cure = "Reading them takes list on pods, replicasets, jobs, " + strings.Join(kinds, ", ") + ". A snapshot file has none."
	case len(kinds) == 0:
		return ""
	default:
		what = "Of the cluster's workloads, " + strings.Join(kinds, ", ") + " were not listed"
		cure = "The login that reads the cluster needs list on them."
		if slices.Equal(kinds, rbac.WorkloadKinds) {
			cure += " A collector older than this version lists none."
		}
	}
	var whose, effects []string
	if slices.Contains(kinds, "cronjobs") {
		whose = append(whose, "a CronJob that did not run in the window")
	}
	if slices.ContainsFunc(kinds, func(k string) bool { return k != "cronjobs" && slices.Contains(rbac.WorkloadKinds, k) }) {
		whose = append(whose, "a workload scaled to zero")
	}
	if len(whose) > 0 {
		effects = append(effects, "what "+strings.Join(whose, " or ")+" needs can read Unused")
	}
	if workloads.Read && !workloads.PodsRead() {
		effects = append(effects, "no note says whose pods started before the window")
	}
	return what + ", so " + strings.Join(effects, ", and ") + ". " + cure
}

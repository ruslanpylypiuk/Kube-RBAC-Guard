package analyze

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// heldProblems lists how res, analysed with hold, proposes something, or
// reads a permission otherwise than free, analysed without it, did where
// the hold must not change a verdict.
func heldProblems(free, res Result, plans []rbac.Plan, hold []string) []string {
	var out []string
	why := strings.Join(hold, "; ")
	if !slices.Equal(res.Held, hold) {
		out = append(out, "Held is "+strings.Join(res.Held, "; "))
	}
	if len(res.Removals) > 0 {
		out = append(out, "a removal")
	}
	if len(res.Risks.Remove)+len(res.Risks.Narrow) > 0 {
		out = append(out, "a Remove first or Narrow first row")
	}
	for i, f := range res.Findings {
		name := f.Grant.Binding.String() + " rule " + f.Grant.Rule.String()
		if f.Verdict == rbac.Unused || f.Verdict == rbac.Redundant {
			out = append(out, name+" reads "+f.Verdict.String())
		}
		if f.Suggestion != nil {
			out = append(out, name+" has a suggestion "+f.Suggestion.Action.String())
		}
		for pi, p := range f.Permissions {
			was := free.Findings[i].Permissions[pi]
			switch was.Verdict {
			case rbac.Unused:
				if p.Verdict != rbac.Unobservable || p.Reason != why {
					out = append(out, name+" "+p.Verb+": an Unused permission reads "+p.Verdict.String()+" ("+p.Reason+")")
				}
			default:
				if p.Verdict != was.Verdict || p.Reason != was.Reason || p.Exception != was.Exception {
					out = append(out, name+" "+p.Verb+": "+was.Verdict.String()+" ("+was.Reason+") reads "+p.Verdict.String()+" ("+p.Reason+")")
				}
			}
		}
	}
	for _, p := range plans {
		if !strings.Contains(p.Skipped, hold[0]) {
			out = append(out, "a plan for "+p.Subject.String()+": "+p.Skipped)
		}
	}
	return out
}

// With a hold nothing is proposed: no permission reads Unused, no grant
// Redundant, and there is no removal, no narrowed rule, no Remove first or
// Narrow first row and no plan. Every verdict the hold does not change, Used,
// Excepted and Unobservable with their reasons, reads as it did without it.
func TestHoldProposesNothing(t *testing.T) {
	t.Parallel()
	const seed, cases = 20261220, 500
	hold := []string{"RBAC was last read at Dec 14 09:58 UTC, and reads have failed since: the grants may have changed"}
	p := newPipeline(t)
	unused, excepted, failed := 0, 0, 0
	for i := range int64(cases) {
		c := genPlanCluster(rand.New(rand.NewSource(seed + i)))
		usage, w := p.collect(c)
		opts := Options{IncludeSystem: true}
		opts.Exceptions = someExceptions(rand.New(rand.NewSource(1)), Analyze(c.snap, usage, w, opts))
		free := Analyze(c.snap, usage, w, opts)
		for _, f := range free.Findings {
			for _, p := range f.Permissions {
				unused += b2i(p.Verdict == rbac.Unused)
				excepted += b2i(p.Verdict == rbac.Excepted)
			}
		}
		opts.Hold = hold
		res := Analyze(c.snap, usage, w, opts)
		plans := Generate(c.snap, usage, w, opts, requesters)
		if problems := heldProblems(free, res, plans, hold); len(problems) > 0 {
			if failed == 0 {
				t.Errorf("seed %d:\n  %s", seed+i, strings.Join(problems, "\n  "))
			}
			failed++
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d clusters propose something under a hold", failed, cases)
	}
	if unused < cases || excepted < cases/10 {
		t.Errorf("%d Unused and %d Excepted permissions in %d clusters; the hold is barely exercised", unused, excepted, cases)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

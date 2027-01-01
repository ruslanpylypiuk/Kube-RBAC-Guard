package analyze

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// anyExceptions excepts some permissions of res, whatever they read, each in
// one of the four scopes, and some of them twice.
func anyExceptions(rng *rand.Rand, res Result) []rbac.Exception {
	var out []rbac.Exception
	for _, f := range res.Findings {
		for _, p := range f.Permissions {
			if rng.Intn(6) != 0 {
				continue
			}
			target := rbac.Target{Subject: f.Grant.Subject, Binding: f.Grant.Binding, Role: f.Grant.Role, Scope: rbac.BindingScope()}
			var err error
			switch rng.Intn(5) {
			case 0:
				target = rbac.Target{Subject: f.Grant.Subject, Scope: rbac.SubjectScope()}
			case 1:
				target.Scope, err = rbac.RuleScope(f.Grant.RuleIndex)
			case 2, 3:
				target.Scope, err = rbac.PermissionScope(f.Grant.RuleIndex, p.Verb, p.APIGroup, p.Resource, p.NonResourceURL)
			}
			if err != nil {
				panic(err)
			}
			e := rbac.Exception{ID: fmt.Sprint("e", len(out)), Target: target}
			if rng.Intn(2) == 0 {
				e.Until = start.Add(time.Duration(rng.Intn(1000)) * time.Hour)
			}
			out = append(out, e)
		}
	}
	return out
}

// An analysis prepared once gives, for any exceptions and in any order, what
// Analyze gives when it does everything anew: no list leaves a trace for the
// next. That holds under a hold, an idle
// threshold, a history and idle workloads too.
func TestPreparedIsAnalyze(t *testing.T) {
	t.Parallel()
	const seed, cases = 20270101, 300
	p := newPipeline(t)
	var excepted, young, redundant, suggested, removals int
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		c := genPlanCluster(rng)
		if rng.Intn(2) == 0 {
			c = genPast(rng, c)
		}
		usage, w := p.collect(c)
		opts := Options{IncludeSystem: rng.Intn(4) > 0, Dates: c.dates()}
		if rng.Intn(2) == 0 {
			w.End = w.Start.Add(time.Duration(1+rng.Intn(12)) * day)
			w = rbactest.Heard(w)
			opts.Workloads = genWorkloads(rng, w)
		}
		if rng.Intn(3) == 0 {
			opts.Idle = time.Duration(1+rng.Intn(100)) * time.Hour
		}
		if rng.Intn(5) == 0 {
			opts.Hold = []string{"RBAC is old", "and so is the log"}
		}
		prepared := Prepare(c.snap, usage, w, opts)
		plain := Analyze(c.snap, usage, w, opts)
		some := anyExceptions(rng, plain)
		for n, exceptions := range [][]rbac.Exception{nil, some, some[:len(some)/2], nil, some} {
			opts.Exceptions = exceptions
			want, got := Analyze(c.snap, usage, w, opts), prepared.With(exceptions)
			if !reflect.DeepEqual(got, want) {
				a, _ := json.MarshalIndent(got.Findings, "", " ")
				b, _ := json.MarshalIndent(want.Findings, "", " ")
				t.Fatalf("seed %d, list %d of %d exceptions: young %d and %d\nprepared %s\nanew %s\n%s", seed+i, n, len(exceptions), got.Young, want.Young, a, b, c)
			}
			if n == 1 {
				excepted += want.Risks.Excepted
				young += plain.Young - want.Young
				removals += len(plain.Removals) - len(want.Removals)
				for fi, f := range want.Findings {
					redundant += b2i(f.Verdict == rbac.Redundant)
					suggested += b2i(!reflect.DeepEqual(f.Suggestion, plain.Findings[fi].Suggestion))
				}
			}
		}
	}
	t.Logf("exceptions keep %d dangerous grants, %d young permissions, %d removals and %d suggestions; %d grants are Redundant", excepted, young, removals, suggested, redundant)
	if min(excepted, young, removals, suggested, redundant) < 20 {
		t.Error("the exceptions change too little to show anything")
	}
}

// Uses gives what the findings of an analysis observed, in their order.
func TestUsesAreWhatFindingsObserved(t *testing.T) {
	t.Parallel()
	const seed, cases = 20270101, 150
	p := newPipeline(t)
	uses := 0
	for i := range int64(cases) {
		c := genPlanCluster(rand.New(rand.NewSource(seed + i)))
		usage, w := p.collect(c)
		var want []Use
		for _, f := range Analyze(c.snap, usage, w, Options{IncludeSystem: true}).Findings {
			if len(f.Observed) > 0 {
				want = append(want, Use{f.Grant, f.Observed})
			}
		}
		if got := Uses(c.snap, usage); !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d: %+v, want %+v\n%s", seed+i, got, want, c)
		}
		uses += len(want)
	}
	if uses < cases {
		t.Errorf("%d grants allowed a request in %d clusters: the test shows little", uses, cases)
	}
}

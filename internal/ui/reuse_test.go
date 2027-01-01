package ui

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

var made = regexp.MustCompile(`"generatedAt":"[^"]*"`)

// A server that keeps what it can between exceptions, reads and thresholds
// answers as one that starts now, byte for byte but for when the view was made:
// with the same views, and the same plans.
func TestReusedWorkChangesNoView(t *testing.T) {
	reused, excepted, planned := 0, 0, 0
	for seed := range int64(4) {
		rnd := rand.New(rand.NewSource(20270101 + seed))
		data, db := madeUp(rnd), collected(t)
		var c *clock
		fetch := func(ctx context.Context) (Inputs, error) {
			in := data
			var err error
			in.At = c.now()
			in.Exceptions, err = (&Exceptions{DB: db, Cluster: "kind"}).list(ctx, in.At)
			return in, err
		}
		s, c := newServer(auth.None{}, fetch)
		s.Exceptions = &Exceptions{DB: db, Cluster: "kind"}
		h := s.Handler()
		preset := "?idle=7d"
		var set []string
		for step := range 25 {
			switch rnd.Intn(6) {
			case 0:
				preset = []string{"", "?idle=3d", "?idle=7d", "?idle=auto"}[rnd.Intn(4)]
			case 1: // the same data is read again, and a 7 day exception may lapse
				refreshed(s, h, c, time.Duration(1+rnd.Intn(4))*24*time.Hour)
			case 2:
				data = madeUp(rnd)
				refreshed(s, h, c, 5*time.Minute)
			case 3:
				if len(set) > 0 {
					i := rnd.Intn(len(set))
					// gone already where it lapsed and its target was excepted anew
					send(h, "DELETE", "/api/v1/exceptions/"+set[i], "")
					set = append(set[:i], set[i+1:]...)
				}
			default:
				var v View
				if err := json.Unmarshal(get(h, "/api/v1/view"+preset).Body.Bytes(), &v); err != nil {
					t.Fatal(err)
				}
				if body := someUnused(rnd, v); body != "" {
					var e rbac.Exception
					w := send(h, "POST", "/api/v1/exceptions", body)
					if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusCreated {
						t.Fatalf("seed %d, step %d: POST %s: %d %s", seed, step, body, w.Code, w.Body)
					}
					set = append(set, e.ID)
				}
			}
			before := s.kept
			got := get(h, "/api/v1/view"+preset)
			if before != nil && s.kept == before {
				reused++
			}
			fresh, fc := newServer(auth.None{}, fetch)
			fc.t = c.now()
			want := get(fresh.Handler(), "/api/v1/view"+preset)
			a, b := made.ReplaceAllString(got.Body.String(), ""), made.ReplaceAllString(want.Body.String(), "")
			if got.Code != http.StatusOK || a != b {
				t.Fatalf("seed %d, step %d, %q:\n%d %s\na server that starts now: %d %s", seed, step, preset, got.Code, a, want.Code, b)
			}
			excepted += strings.Count(a, `"verdict":"Excepted"`)
			if preset == "?idle=auto" {
				continue // a plan names its threshold
			}
			for _, g := range rbac.ExpandGrants(data.Snapshot) {
				if g.Subject.Kind == rbac.KindGroup {
					continue
				}
				u := planURL(g.Subject.String(), strings.TrimPrefix(preset, "?idle="))
				got, want := get(h, u), get(fresh.Handler(), u)
				if got.Code != want.Code || got.Body.String() != want.Body.String() {
					t.Fatalf("seed %d, step %d, %s:\n%d %s\na server that starts now: %d %s", seed, step, u, got.Code, got.Body, want.Code, want.Body)
				}
				if got.Code == http.StatusOK {
					planned++
				}
				break
			}
		}
	}
	t.Logf("%d views reused an analysis, %d permissions read Excepted, %d plans", reused, excepted, planned)
	if reused < 15 || excepted < 50 || planned < 15 {
		t.Errorf("%d views reused an analysis, %d permissions read Excepted and %d plans were made: the test shows little", reused, excepted, planned)
	}
}

// someUnused is a request that excepts an unused permission of v, in any scope.
func someUnused(rnd *rand.Rand, v View) string {
	var all []ExceptionRequest
	for _, s := range v.Report.Subjects {
		for _, b := range s.Bindings {
			for _, r := range b.Rules {
				for _, p := range r.Permissions {
					if p.Verdict != rbac.Unused {
						continue
					}
					rule, _ := rbac.RuleScope(r.RuleIndex)
					perm, _ := rbac.PermissionScope(r.RuleIndex, p.Verb, p.APIGroup, p.Resource, p.NonResourceURL)
					for _, scope := range []rbac.Scope{rbac.BindingScope(), rule, perm} {
						all = append(all, ExceptionRequest{Target: rbac.Target{Subject: s.Subject, Binding: b.Binding, Role: b.Role, Scope: scope}})
					}
					all = append(all, ExceptionRequest{Target: rbac.Target{Subject: s.Subject, Scope: rbac.SubjectScope()}})
				}
			}
		}
	}
	if len(all) == 0 {
		return ""
	}
	r := all[rnd.Intn(len(all))]
	r.Duration = []string{"7d", "30d"}[rnd.Intn(2)]
	body, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(body)
}

// The analysis is kept for who excepts next, so there is none where nobody can.
func TestNoAnalysisIsKeptWithoutExceptions(t *testing.T) {
	for name, c := range map[string]struct {
		readOnly, held, keeps bool
	}{"writable": {keeps: true}, "read-only": {readOnly: true}, "held": {held: true}} {
		in := madeUp(rand.New(rand.NewSource(1)))
		s, _ := newServer(auth.None{}, static(in))
		s.ReadOnly = c.readOnly
		if c.held {
			s.MaxRBACAge = time.Nanosecond
			s.Fetch = func(context.Context) (Inputs, error) { in.CheckedAt, in.Age = t0, time.Hour; return in, nil }
		}
		if w := get(s.Handler(), "/api/v1/view"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"held"`) != c.held {
			t.Fatalf("%s: %d %.300s", name, w.Code, w.Body)
		}
		if (s.kept != nil) != c.keeps {
			t.Errorf("%s: an analysis is kept: %v", name, s.kept != nil)
		}
	}
}

// ?idle=auto is the view of the threshold the page opens on, in one request: a
// week, or the whole window while the log is shorter.
func TestAutoIdleIsTheDefaultPreset(t *testing.T) {
	for days, preset := range map[int]string{8: "?idle=7d", 6: ""} {
		in := madeUp(rand.New(rand.NewSource(1)))
		in.Window.Start = in.Window.End.Add(-time.Duration(days) * 24 * time.Hour)
		s, _ := newServer(auth.None{}, static(in))
		h := s.Handler()
		auto, want := get(h, "/api/v1/view?idle=auto"), get(h, "/api/v1/view"+preset)
		if auto.Code != http.StatusOK || auto.Body.String() != want.Body.String() || auto.Header().Get("ETag") != want.Header().Get("ETag") || len(s.cur.views) != 1 {
			t.Errorf("%d days of log: %d, %d views, tags %s and %s", days, auto.Code, len(s.cur.views), auto.Header().Get("ETag"), want.Header().Get("ETag"))
		}
	}
	s, _ := newServer(auth.None{}, static(inputsWith(3)))
	if w := get(s.Handler(), "/api/v1/view?idle=1d"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "idle must be one of 3d, 7d, 30d, auto") {
		t.Errorf("idle=1d: %d %s", w.Code, w.Body)
	}
}

// Another audit policy changes what may read Unused, so a read that finds one
// gives a new view though nothing else changed.
func TestANewAuditPolicyDropsTheView(t *testing.T) {
	in := madeUp(rand.New(rand.NewSource(1)))
	s, c := newServer(auth.None{}, func(context.Context) (Inputs, error) { return in, nil })
	h := s.Handler()
	tag := get(h, "/api/v1/view").Header().Get("ETag")
	refreshed(s, h, c, 5*time.Minute)
	if again := get(h, "/api/v1/view").Header().Get("ETag"); again != tag {
		t.Fatalf("the same data changed the view from %s to %s", tag, again)
	}
	in.Window.AuditPolicies = []rbac.AuditPolicy{{Policy: `{"kind":"Policy","apiVersion":"audit.k8s.io/v1","rules":[{"level":"None"}]}`}}
	refreshed(s, h, c, 5*time.Minute)
	if again := get(h, "/api/v1/view").Header().Get("ETag"); again == tag {
		t.Error("the view of the old policy is still served")
	}
}

// The switcher asks for the clusters without their summaries, and no cluster is
// read for that.
func TestClustersWithoutSummaries(t *testing.T) {
	ft := newFleet(t, "a", "b")
	w := get(ft.h, "/api/v1/clusters?summaries=false")
	ft.wait()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"rbacAge"`) || strings.Contains(w.Body.String(), `"counting"`) || ft.f.counts != nil {
		t.Errorf("%d %s, counted %v", w.Code, w.Body, ft.f.counts)
	}
	ft.summaries(t)
	if w := get(ft.h, "/api/v1/clusters?summaries=false"); strings.Contains(w.Body.String(), `"summary"`) {
		t.Errorf("summaries that were not asked for: %s", w.Body)
	}
}

// A cluster in memory is counted from the default view it serves, and one that
// was not opened on it yet keeps the view its count derived.
func TestSummaryIsTheServedViews(t *testing.T) {
	ft := newFleet(t, "a", "b")
	for _, name := range []string{"a", "b"} {
		ft.view(t, name)
	}
	a, b := ft.f.open[0].cur, ft.f.open[1].cur
	a.views[""].count.summary.Dangerous = 615
	delete(b.views, "")
	if list := ft.summaries(t); list["a"].Summary.Dangerous != 615 || removals(list["b"]) != "2 of 3, 1" {
		t.Errorf("a %+v, b %+v", list["a"].Summary, list["b"].Summary)
	}
	if b.views[""].gz == nil {
		t.Error("the view derived to count b is not kept")
	}
}

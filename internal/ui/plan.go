package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// servePlan answers GET /api/v1/plan?subject=&idle=: the plan generate
// writes for one identity, as YAML to save and apply, derived from the same
// inputs and idle threshold as the view, so it agrees with the page.
func (s *Server) servePlan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	preset := q.Get("idle")
	if _, ok := idlePresets[preset]; preset != "" && !ok {
		jsonError(w, http.StatusBadRequest, "idle must be one of "+names(idleList))
		return
	}
	if q.Get("subject") == "" {
		jsonError(w, http.StatusBadRequest, "subject is required: ServiceAccount:<namespace>/<name> or User:<name>")
		return
	}
	id, err := rbac.ParseSubject(q.Get("subject"))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "subject: "+err.Error())
		return
	}
	cur, err := s.inputs(r.Context())
	if err != nil {
		readFailure(w, err)
		return
	}
	if held := s.held(cur, s.Now()); held != nil {
		jsonError(w, http.StatusConflict, "no plan: "+strings.Join(held.Reasons, "; "))
		return
	}
	if window := cur.in.Window; window.EventsCounted == 0 {
		why := report.NothingCounted(window)
		if why == "" {
			why = "no request has been recorded yet"
		}
		jsonError(w, http.StatusConflict, "no plan: "+why)
		return
	}
	p := s.plan(cur, preset, id)
	if p.skipped != "" {
		jsonError(w, http.StatusUnprocessableEntity, id.String()+": no plan: "+p.skipped)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+p.file+`"`)
	_, _ = w.Write(p.yaml)
}

// plan is the plan of one identity as the file the page saves, or why there
// is none.
type plan struct {
	skipped string
	file    string
	yaml    []byte
}

func (in Inputs) plan(idle time.Duration, id rbac.Subject) plan {
	usage, _, window := analyze.Recent(in.Usage, in.Window, idle)
	opts := analyze.Options{Exceptions: rbac.ActiveExceptions(in.Exceptions, in.At), Idle: idle, Dates: in.Dates, Workloads: in.Workloads}
	p := analyze.Generate(in.Snapshot, usage, window, opts, []rbac.Subject{id})[0]
	if p.Skipped != "" {
		return plan{skipped: p.Skipped}
	}
	// The steps read the YAML as the file the page saves. A plan's name
	// holds only [a-z0-9.-], so it needs no escaping in the header.
	file := p.Name + ".yaml"
	var yaml bytes.Buffer
	_ = report.WritePlansYAML(&yaml, report.BuildPlans(window, idle, []rbac.Plan{p}, file))
	return plan{file: file, yaml: yaml.Bytes()}
}

// planKey holds all that a plan derives from, so a plan kept by it is never
// out of date: a write of an exception or a read of other data asks for
// another key.
type planKey struct {
	inputs [sha256.Size]byte
	preset string
	id     rbac.Subject
}

// plans are those made lately. All are dropped once they take maxPlanBytes:
// any name may be asked for.
type plans struct {
	mu   sync.Mutex
	made map[planKey]plan
	size int
}

const (
	maxPlanBytes = 8 << 20
	// planOverhead is about what a plan takes beside its text.
	planOverhead = 512
)

func (c *plans) get(k planKey) (plan, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.made[k]
	return p, ok
}

func (c *plans) put(k planKey, p plan) {
	size := planOverhead + len(k.id.Namespace) + len(k.id.Name) + len(p.skipped) + len(p.yaml)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.made == nil || c.size+size > maxPlanBytes {
		c.made, c.size = map[planKey]plan{}, 0
	}
	if _, ok := c.made[k]; !ok && size <= maxPlanBytes {
		c.made[k] = p
		c.size += size
	}
}

// plan returns the plan of id from cur, made once for all who ask for it.
func (s *Server) plan(cur *inputs, preset string, id rbac.Subject) plan {
	k := planKey{preset: preset, id: id}
	if cur.sum != ([sha256.Size]byte{}) {
		// The window's JSON, and so the digest, leaves out the audit policies.
		h := sha256.New()
		h.Write(cur.sum[:])
		_ = json.NewEncoder(h).Encode(cur.in.Window.AuditPolicies)
		k.inputs = [sha256.Size]byte(h.Sum(nil))
		if p, ok := s.plans.get(k); ok {
			return p
		}
	}
	// As a view's, the key holds the address of the inputs.
	v, _, _ := s.flight.Do(fmt.Sprintf("plan %s %p %s", preset, cur, id), func() (any, error) {
		p := cur.in.plan(idlePresets[preset], id)
		if k.inputs != ([sha256.Size]byte{}) {
			s.plans.put(k, p)
		}
		return p, nil
	})
	return v.(plan)
}

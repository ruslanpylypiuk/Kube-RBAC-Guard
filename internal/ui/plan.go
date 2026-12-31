package ui

import (
	"net/http"
	"strings"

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
	idle, ok := idlePresets[preset]
	if preset != "" && !ok {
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
	in := cur.in
	if in.Window.EventsCounted == 0 {
		why := report.NothingCounted(in.Window)
		if why == "" {
			why = "no request has been recorded yet"
		}
		jsonError(w, http.StatusConflict, "no plan: "+why)
		return
	}
	usage, _, window := analyze.Recent(in.Usage, in.Window, idle)
	opts := analyze.Options{Exceptions: rbac.ActiveExceptions(in.Exceptions, in.At), Idle: idle, Dates: in.Dates, Workloads: in.Workloads}
	p := analyze.Generate(in.Snapshot, usage, window, opts, []rbac.Subject{id})[0]
	if p.Skipped != "" {
		jsonError(w, http.StatusUnprocessableEntity, id.String()+": no plan: "+p.Skipped)
		return
	}
	// The steps read the YAML as the file the page saves. A plan's name
	// holds only [a-z0-9.-], so it needs no escaping in the header.
	file := p.Name + ".yaml"
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	_ = report.WritePlansYAML(w, report.BuildPlans(window, idle, []rbac.Plan{p}, file))
}

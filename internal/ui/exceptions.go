package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// maxExceptionBody caps a POST /api/v1/exceptions body.
const maxExceptionBody = 8 << 10

// durationList holds the durations POST /api/v1/exceptions accepts; 0 is never.
var (
	durationList       = []Length{{"7d", 7 * 24 * 3600}, {"30d", 30 * 24 * 3600}, {"never", 0}}
	exceptionDurations = lengths(durationList)
)

// Exceptions keeps the served cluster's exceptions in the collector's
// database. Each call opens it: the file may not exist when serve starts,
// and writes are rare.
type Exceptions struct{ DB, Cluster string }

func (x *Exceptions) list(ctx context.Context, now time.Time) ([]rbac.Exception, error) {
	st, err := store.OpenReadOnly(x.DB)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer st.Close()
	all, err := st.Exceptions(ctx, x.Cluster)
	return rbac.ActiveExceptions(all, now), err
}

func (x *Exceptions) put(ctx context.Context, e rbac.Exception) error {
	w, err := store.OpenExceptionWriter(x.DB)
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Put(ctx, e)
}

func (x *Exceptions) remove(ctx context.Context, id string) (bool, error) {
	w, err := store.OpenExceptionWriter(x.DB)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer w.Close()
	return w.Delete(ctx, x.Cluster, id)
}

// exceptionRequest is the body of POST /api/v1/exceptions. It lapses after
// Duration, or at Until, which restores a removed exception (Undo).
type exceptionRequest struct {
	rbac.Target
	Duration string    `json:"duration,omitempty"`
	Until    time.Time `json:"until,omitzero"`
	Reason   string    `json:"reason"`
}

// end is when the exception lapses, zero for never: Duration from now, or
// Until, which must come within the longest duration that lapses.
func (r exceptionRequest) end(now time.Time) (time.Time, error) {
	if r.Until.IsZero() {
		d, ok := exceptionDurations[r.Duration]
		if !ok {
			return time.Time{}, errors.New("duration must be one of " + names(durationList))
		}
		if d == 0 {
			return time.Time{}, nil
		}
		return now.Add(d), nil
	}
	if r.Duration != "" {
		return time.Time{}, errors.New("give a duration or an end date, not both")
	}
	if !r.Until.After(now) || r.Until.After(now.Add(longest())) {
		return time.Time{}, fmt.Errorf("the end date must come within %d days", int(longest().Hours()/24))
	}
	return r.Until.UTC(), nil
}

func (s *Server) listExceptions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Exceptions.list(r.Context(), s.Now())
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if list == nil {
		list = []rbac.Exception{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": list})
}

// writer guards a write: refused in read-only mode, only for a signed-in
// user, and only from a page of this site. The browser sets Origin on every
// POST and DELETE, and no page on another site can set it to this one, so
// a missing or foreign Origin is refused.
func (s *Server) writer(next func(w http.ResponseWriter, r *http.Request, user string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.ReadOnly {
			w.Header().Set("Allow", "GET")
			jsonError(w, http.StatusMethodNotAllowed, "this UI is read-only (serve --read-only)")
			return
		}
		user, ok := auth.User(r)
		if !ok {
			jsonError(w, http.StatusUnauthorized, "sign in to change exceptions")
			return
		}
		if !sameOrigin(r) {
			jsonError(w, http.StatusForbidden, "changes must come from this site's own page")
			return
		}
		next(w, r, user)
	}
}

func sameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil &&
		u.Path == "" && u.RawQuery == "" && u.Fragment == "" && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) createException(w http.ResponseWriter, r *http.Request, user string) {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		jsonError(w, http.StatusUnsupportedMediaType, "send the exception as application/json")
		return
	}
	var req exceptionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExceptionBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
			jsonError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the body is over %d bytes", maxExceptionBody))
			return
		}
		jsonError(w, http.StatusBadRequest, "body: "+err.Error())
		return
	}
	if dec.More() {
		jsonError(w, http.StatusBadRequest, "body: one JSON object expected")
		return
	}
	now := s.Now().UTC()
	until, err := req.end(now)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.Validate(); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if err := rbac.ValidReason(req.Reason); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Scope.IsSubject() && until.IsZero() {
		jsonError(w, http.StatusBadRequest, "all findings of an identity can be excepted for "+lasting()+", not never")
		return
	}
	if code, msg := s.granted(req.Target); code != 0 {
		jsonError(w, code, msg)
		return
	}
	e := rbac.Exception{ID: rand.Text(), Cluster: s.Exceptions.Cluster, Target: req.Target, Reason: req.Reason, CreatedBy: user, CreatedAt: now, Until: until}
	if err := s.Exceptions.put(r.Context(), e); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, store.ErrNoExceptionsTable) {
			code = http.StatusServiceUnavailable
		}
		s.Logf("exception: %v", err)
		jsonError(w, code, "could not save the exception: "+err.Error())
		return
	}
	s.invalidate()
	lapses := "never"
	if !until.IsZero() {
		lapses = until.Format(time.RFC3339)
	}
	s.Logf("exception %s added by %q: %q, until %s", e.ID, user, e.Target, lapses)
	writeJSON(w, http.StatusCreated, e)
}

// longest is the longest duration that lapses.
func longest() time.Duration {
	var d time.Duration
	for _, l := range durationList {
		d = max(d, time.Duration(l.Seconds)*time.Second)
	}
	return d
}

// lasting names the durations that lapse: "7d or 30d".
func lasting() string {
	var out []string
	for _, l := range durationList {
		if l.Seconds > 0 {
			out = append(out, l.Name)
		}
	}
	return strings.Join(out, " or ")
}

// granted refuses, with a status and why, a target that no grant in the
// cluster has now: an exception for access nobody has yet would hide it
// once someone grants it.
func (s *Server) granted(t rbac.Target) (int, string) {
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	cur, err := s.current(gen)
	if err == nil && cur.in.Window.EventsSeen == 0 {
		// read while the collector had recorded nothing: it may have since
		s.expire(cur)
		cur, err = s.current(gen)
	}
	if err != nil {
		return http.StatusServiceUnavailable, "cannot read the cluster's RBAC to check the exception: " + err.Error()
	}
	if cur.in.Window.EventsCounted == 0 {
		return http.StatusServiceUnavailable, "the collector has counted no request yet, so there is nothing to except"
	}
	for _, g := range rbac.ExpandGrants(cur.in.Snapshot) {
		if g.Subject == t.Subject && (t.Scope.IsSubject() || g.Binding == t.Binding && g.Role == t.Role) {
			return 0, ""
		}
	}
	if t.Scope.IsSubject() {
		return http.StatusBadRequest, t.Subject.String() + " has no binding in the cluster: except only access it has"
	}
	return http.StatusBadRequest, fmt.Sprintf("%s is not bound through %s to %s", t.Subject, t.Binding, t.Role)
}

func (s *Server) deleteException(w http.ResponseWriter, r *http.Request, user string) {
	id := r.PathValue("id")
	if len(id) > 64 || strings.ContainsFunc(id, func(c rune) bool { return (c < 'A' || c > 'Z') && (c < '0' || c > '9') }) {
		jsonError(w, http.StatusNotFound, "no such exception")
		return
	}
	found, err := s.Exceptions.remove(r.Context(), id)
	if err != nil {
		s.Logf("exception: %v", err)
		jsonError(w, http.StatusInternalServerError, "could not remove the exception: "+err.Error())
		return
	}
	if !found {
		jsonError(w, http.StatusNotFound, "no such exception")
		return
	}
	s.invalidate()
	s.Logf("exception %s removed by %q", id, user)
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

const (
	// maxExceptionBody caps a POST /api/v1/exceptions body of one exception.
	maxExceptionBody = 8 << 10
	// maxBatch caps the exceptions of one POST, or the ids of one DELETE.
	maxBatch = 500
)

// durationList holds the durations POST /api/v1/exceptions accepts; 0 is never.
var (
	durationList       = []Length{{"7d", 7 * 24 * 3600}, {"30d", 30 * 24 * 3600}, {"never", 0}}
	exceptionDurations = lengths(durationList)
)

// Exceptions keeps one cluster's exceptions in the collector's database.
// Each call opens it: the file may not exist when serve starts, and writes
// are rare. PasswordFile holds a Postgres database's password.
type Exceptions struct {
	DB, Cluster, PasswordFile string

	writes atomic.Uint64
}

// written is how many writes changed the exceptions so far.
func (x *Exceptions) written() uint64 {
	if x == nil {
		return 0
	}
	return x.writes.Load()
}

func (x *Exceptions) list(ctx context.Context, now time.Time) ([]rbac.Exception, error) {
	st, err := store.OpenReadOnly(x.DB, store.PasswordFile(x.PasswordFile))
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

// put stores the exceptions, all or none.
func (x *Exceptions) put(ctx context.Context, list []rbac.Exception) error {
	w, err := store.OpenExceptionWriter(x.DB, store.PasswordFile(x.PasswordFile))
	if err != nil {
		return err
	}
	defer w.Close()
	if err := w.Put(ctx, list...); err != nil {
		return err
	}
	x.writes.Add(1)
	return nil
}

// remove deletes the exceptions with the ids, all or none: none when some
// are missing, which it returns.
func (x *Exceptions) remove(ctx context.Context, ids []string) (missing []string, err error) {
	w, err := store.OpenExceptionWriter(x.DB, store.PasswordFile(x.PasswordFile))
	if errors.Is(err, fs.ErrNotExist) {
		return ids, nil
	}
	if err != nil {
		return nil, err
	}
	defer w.Close()
	missing, err = w.Delete(ctx, x.Cluster, ids...)
	if err == nil && len(missing) == 0 {
		x.writes.Add(1)
	}
	return missing, err
}

// ExceptionRequest is the body of POST /api/v1/exceptions. It lapses after
// Duration, or at Until, which restores a removed exception (Undo).
type ExceptionRequest struct {
	rbac.Target
	Duration string    `json:"duration,omitempty"`
	Until    time.Time `json:"until,omitzero"`
	Reason   string    `json:"reason"`
}

// end is when the exception lapses, zero for never: Duration from now, or
// Until, which must come within the longest duration that lapses.
func (r ExceptionRequest) end(now time.Time) (time.Time, error) {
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

// createException adds one exception, or a JSON array of them at once:
// all are checked before any is stored, all are stored or none, and the
// views are derived again once.
func (s *Server) createException(w http.ResponseWriter, r *http.Request, user string) {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		jsonError(w, http.StatusUnsupportedMediaType, "send the exception as application/json")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBatch*maxExceptionBody))
	batch := bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("["))
	limit := maxExceptionBody
	if batch {
		limit = maxBatch * maxExceptionBody
	}
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig || len(data) > limit {
		jsonError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the body is over %d bytes", limit))
		return
	}
	if err != nil {
		jsonError(w, http.StatusBadRequest, "body: "+err.Error())
		return
	}
	var reqs []ExceptionRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if batch {
		err = dec.Decode(&reqs)
	} else {
		reqs = make([]ExceptionRequest, 1)
		err = dec.Decode(&reqs[0])
	}
	if err != nil {
		jsonError(w, http.StatusBadRequest, "body: "+err.Error())
		return
	}
	if dec.More() {
		jsonError(w, http.StatusBadRequest, "body: one JSON object or array expected")
		return
	}
	if batch && (len(reqs) == 0 || len(reqs) > maxBatch) {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("send between 1 and %d exceptions", maxBatch))
		return
	}
	now := s.Now().UTC()
	list := make([]rbac.Exception, len(reqs))
	seen := map[rbac.Target]int{}
	for i, req := range reqs {
		which := ""
		if batch {
			which = fmt.Sprintf("exception %d: ", i+1)
		}
		e, err := req.Exception(now)
		if err != nil {
			jsonError(w, http.StatusBadRequest, which+err.Error())
			return
		}
		if j, ok := seen[e.Target]; ok {
			jsonError(w, http.StatusBadRequest, fmt.Sprintf("%sthe same target as exception %d", which, j+1))
			return
		}
		seen[e.Target] = i
		e.ID, e.Cluster, e.CreatedBy, e.CreatedAt = rand.Text(), s.Exceptions.Cluster, user, now
		list[i] = e
	}
	if code, msg := s.granted(r.Context(), list); code != 0 {
		jsonError(w, code, msg)
		return
	}
	if err := s.Exceptions.put(r.Context(), list); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, store.ErrNoExceptionsTable) {
			code = http.StatusServiceUnavailable
		}
		s.Logf("exception: %v", err)
		what := "the exception"
		if batch {
			what = "the exceptions"
		}
		jsonError(w, code, "could not save "+what+": "+err.Error())
		return
	}
	for _, e := range list {
		lapses := "never"
		if !e.Until.IsZero() {
			lapses = e.Until.Format(time.RFC3339)
		}
		s.Logf("exception %s added by %q: %q, until %s", e.ID, user, e.Target, lapses)
	}
	if batch {
		writeJSON(w, http.StatusCreated, list)
		return
	}
	writeJSON(w, http.StatusCreated, list[0])
}

// Exception checks the request and returns the exception it asks for,
// without its id and author.
func (r ExceptionRequest) Exception(now time.Time) (rbac.Exception, error) {
	until, err := r.end(now)
	if err != nil {
		return rbac.Exception{}, err
	}
	if err := r.Validate(); err != nil {
		return rbac.Exception{}, err
	}
	reason := strings.TrimSpace(r.Reason)
	if err := rbac.ValidReason(reason); err != nil {
		return rbac.Exception{}, err
	}
	if r.Scope.IsSubject() && until.IsZero() {
		return rbac.Exception{}, errors.New("all findings of an identity can be excepted for " + lasting() + ", not never")
	}
	return rbac.Exception{Target: r.Target, Reason: reason, Until: until}, nil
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
func (s *Server) granted(ctx context.Context, list []rbac.Exception) (int, string) {
	cur, err := s.inputs(ctx)
	if err == nil && cur.in.Window.EventsSeen == 0 {
		// read while the collector had recorded nothing: it may have since
		cur, err = s.wait(ctx, "read", s.read)
	}
	if err != nil {
		what, why := describe(err)
		return http.StatusServiceUnavailable, "cannot read " + what + " to check the exception: " + why
	}
	if cur.in.Window.EventsCounted == 0 {
		return http.StatusServiceUnavailable, "the collector has counted no request yet, so there is nothing to except"
	}
	named := map[rbac.Subject]bool{}
	for _, e := range list {
		named[e.Subject] = true
	}
	grants := rbac.GrantsTo(cur.in.Snapshot, func(s rbac.Subject) bool { return named[s] })
	for i, e := range list {
		t := e.Target
		if slices.ContainsFunc(grants, t.Granted) {
			continue
		}
		which := ""
		if len(list) > 1 {
			which = fmt.Sprintf("exception %d: ", i+1)
		}
		if t.Scope.IsSubject() {
			return http.StatusBadRequest, which + t.Subject.String() + " has no binding in the cluster: except only access it has"
		}
		whole := rbac.Target{Subject: t.Subject, Binding: t.Binding, Role: t.Role, Scope: rbac.BindingScope()}
		if slices.ContainsFunc(grants, whole.Granted) {
			return http.StatusBadRequest, fmt.Sprintf("%s%s does not grant %s now: reload the page and except only access it has", which, t.Role, t.Scope)
		}
		return http.StatusBadRequest, fmt.Sprintf("%s%s is not bound through %s to %s", which, t.Subject, t.Binding, t.Role)
	}
	return 0, ""
}

func validID(id string) bool {
	return id != "" && len(id) <= 64 && !strings.ContainsFunc(id, func(c rune) bool { return (c < 'A' || c > 'Z') && (c < '0' || c > '9') })
}

func (s *Server) deleteException(w http.ResponseWriter, r *http.Request, user string) {
	s.removeExceptions(w, r, user, []string{r.PathValue("id")})
}

// deleteExceptions removes the exceptions named by the id parameters,
// DELETE /api/v1/exceptions?id=A&id=B, all or none.
func (s *Server) deleteExceptions(w http.ResponseWriter, r *http.Request, user string) {
	ids := slices.Compact(slices.Sorted(slices.Values(r.URL.Query()["id"])))
	if len(ids) == 0 || len(ids) > maxBatch {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("name between 1 and %d exceptions with id=", maxBatch))
		return
	}
	s.removeExceptions(w, r, user, ids)
}

// removeExceptions removes the exceptions with the ids, or answers 404 with
// the missing ones and removes none.
func (s *Server) removeExceptions(w http.ResponseWriter, r *http.Request, user string, ids []string) {
	missing := slices.DeleteFunc(slices.Clone(ids), validID)
	if len(missing) == 0 {
		var err error
		if missing, err = s.Exceptions.remove(r.Context(), ids); err != nil {
			s.Logf("exception: %v", err)
			jsonError(w, http.StatusInternalServerError, "could not remove the exception: "+err.Error())
			return
		}
	}
	if len(missing) > 0 {
		msg := "no such exception"
		if len(ids) > 1 {
			msg = fmt.Sprintf("no exception has %d of the %d ids, so none was removed", len(missing), len(ids))
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": msg, "missing": missing})
		return
	}
	for _, id := range ids {
		s.Logf("exception %s removed by %q", id, user)
	}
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

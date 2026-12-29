package ui

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// viewOf stores window, given as JSON, with demo/excess's get, and returns
// the view the loader derives, as JSON.
func viewOf(t *testing.T, window string) map[string]any {
	t.Helper()
	var w rbac.Window
	if err := json.Unmarshal([]byte(window), &w); err != nil {
		t.Fatal(err)
	}
	w.Cluster, w.Start, w.End = "kind", t0, t0.Add(time.Hour)
	w = rbactest.Heard(w)
	path := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	var usage []rbac.Usage
	if w.EventsCounted > 0 {
		usage = []rbac.Usage{use(excess, "get", "pods", "demo")}
	}
	err = st.Flush(context.Background(), usage, w, rbac.Cursor{Source: "a"})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	v, err := load(loader(t, path), 0)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Stored events that credited no request give no report, which would call
// every permission unused: the view says why instead.
func TestViewRefusesWhenNoRequestWasCounted(t *testing.T) {
	v := viewOf(t, `{"eventsSeen": 20, "eventsUndecided": 20}`)
	why, _ := v["unusable"].(string)
	if !strings.Contains(why, "none of the 20 events") || !strings.Contains(why, "authorization.k8s.io/decision") {
		t.Errorf("unusable = %q", why)
	}
	r := v["report"].(map[string]any)
	if subjects, _ := r["subjects"].([]any); len(subjects) != 0 {
		t.Errorf("a view of nothing counted lists %d subjects", len(subjects))
	}
	if seen := r["window"].(map[string]any)["eventsSeen"]; seen != float64(20) {
		t.Errorf("the view hides the events seen: %v", seen)
	}

	if v := viewOf(t, `{"eventsSeen": 4, "eventsCounted": 4}`); v["unusable"] != nil {
		t.Errorf("a counted window is unusable: %v", v["unusable"])
	}
}

// A view whose requests mostly credited no one carries the warning the page
// puts in front.
func TestViewWarnsWhenMostRequestsWereNotCredited(t *testing.T) {
	v := viewOf(t, `{"eventsSeen": 8, "eventsCounted": 2, "eventsUndecided": 6}`)
	warnings, _ := v["report"].(map[string]any)["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "6 of 8") {
		t.Errorf("warnings %v", warnings)
	}
}

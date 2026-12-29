// Package rbactest completes what tests write by hand: it dates RBAC objects
// as the API server dates those it stores, since without managedFields nothing
// an object grants can read Unused, and fills in what a window has seen.
package rbactest

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// longAgo is before the window of any test.
var longAgo = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Entry is the managedFields entry of a manager that owns the top-level
// field, such as rules, and wrote last at at, or with no time when at is zero.
func Entry(at time.Time, field string) metav1.ManagedFieldsEntry {
	e := metav1.ManagedFieldsEntry{Manager: "kubectl", Operation: metav1.ManagedFieldsOperationUpdate,
		APIVersion: "rbac.authorization.k8s.io/v1", FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{}}
	e.FieldsV1.SetRawString(`{"f:` + field + `":{}}`)
	if !at.IsZero() {
		e.Time = &metav1.Time{Time: at}
	}
	return e
}

// Old are the managedFields of an object whose field was written once, long
// before the window of any test.
func Old(field string) []metav1.ManagedFieldsEntry {
	return []metav1.ManagedFieldsEntry{Entry(longAgo, field)}
}

// Dated gives Old managedFields to every object of s that has none.
func Dated(s rbac.Snapshot) rbac.Snapshot {
	date := func(m *metav1.ObjectMeta, field string) {
		if m.ManagedFields == nil {
			m.ManagedFields = Old(field)
		}
	}
	for i := range s.Roles {
		date(&s.Roles[i].ObjectMeta, "rules")
	}
	for i := range s.ClusterRoles {
		date(&s.ClusterRoles[i].ObjectMeta, "rules")
	}
	for i := range s.RoleBindings {
		date(&s.RoleBindings[i].ObjectMeta, "subjects")
	}
	for i := range s.ClusterRoleBindings {
		date(&s.ClusterRoleBindings[i].ObjectMeta, "subjects")
	}
	return s
}

// Heard gives w an event of every class of request at its start and at its
// end, as any cluster that runs has. Without them no permission to get, list
// or watch can read Unused.
func Heard(w rbac.Window) rbac.Window {
	w.Seen = map[string]rbac.Span{}
	for _, class := range rbac.Classes {
		w.Seen[class] = rbac.Span{First: w.Start, Last: w.End}
	}
	return w
}

// ParseSnapshot is kube.ParseSnapshot with the objects Dated.
func ParseSnapshot(yaml []byte) (rbac.Snapshot, error) {
	s, err := kube.ParseSnapshot(yaml)
	return Dated(s), err
}

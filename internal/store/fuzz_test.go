package store_test

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

// Random bytes in every string field of an audit event go through the
// normalizer and one flush into each store, and the birth it tells, if any,
// before it. No write fails, and the stores return equal rows. Postgres takes part when KRG_TEST_POSTGRES names a
// server.
func FuzzEventFlush(f *testing.F) {
	f.Add("alice", "ops", "", "", "", "", "get", "/api/v1/namespaces/a/pods/p", "", "pods", "", "a", "p")
	f.Add("al\x00ice", "o\x00ps", "", "", "", "", "get", "/api/%ff%00/%c3%28", "", "", "", "", "")
	f.Add("ops", "", "system:serviceaccount:n\x00s:b", "g\x00", "k\x00", "v\x00", "get", "/api/v1/namespaces/a/pods/p", "", "pods", "s\x00", "a\x00", "p\x00")
	f.Add("system:serviceaccount:d\xffemo:w\xfe", "\xed\xa0\x80", "", "", "", "", "li\xc3(st", "/apis/x\xff/v1", "x\xff", "w\x80dgets", "st\x00atus", "n\xff", "Ünï\x00")
	f.Add("ops", "", "carol", "", "scopes\xff", "a\x00", "create", "/api/v1/namespaces/a/configmaps", "", "configmaps", "", "a", "")

	f.Add("ops", "", "", "", "", "", "create", "/api/v1/namespaces/a/serviceaccounts", "", "serviceaccounts", "", "a", "late")

	ctx := context.Background()
	targets := []string{newSQLite(f)}
	if os.Getenv("KRG_TEST_POSTGRES") != "" {
		targets = append(targets, storetest.Postgres(f))
	}
	var writers []store.Writer
	var readers []store.Reader
	for _, target := range targets {
		w, err := store.Open(target)
		if err != nil {
			f.Fatal(err)
		}
		f.Cleanup(func() { w.Close() })
		r, err := store.OpenReadOnly(target)
		if err != nil {
			f.Fatal(err)
		}
		f.Cleanup(func() { r.Close() })
		writers, readers = append(writers, w), append(readers, r)
	}
	var runs atomic.Int64
	at := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, user, group, asUser, asGroup, extraKey, extraValue, verb, uri, apiGroup, resource, subresource, namespace, name string) {
		ev := &auditv1.Event{
			AuditID:     "a",
			Stage:       auditv1.StageResponseComplete,
			RequestURI:  uri,
			Verb:        verb,
			User:        authnv1.UserInfo{Username: user, Groups: []string{group}},
			Annotations: map[string]string{audit.DecisionAnnotation: "allow"},
		}
		if asUser != "" {
			ev.ImpersonatedUser = &authnv1.UserInfo{Username: asUser, Groups: []string{asGroup},
				Extra: map[string]authnv1.ExtraValue{extraKey: {extraValue}}}
		}
		if resource != "" {
			ev.ObjectRef = &auditv1.ObjectReference{APIGroup: apiGroup, Resource: resource, Subresource: subresource, Namespace: namespace, Name: name}
		}
		// Each input writes a cluster of its own in the shared stores.
		cluster := fmt.Sprintf("fuzz-%d", runs.Add(1))
		_, accesses := audit.NewNormalizer(cluster, func(string, string, string) bool { return true }, nil, 0).Normalize(ev)
		byKey := map[rbac.AccessKey]*rbac.Usage{}
		for _, a := range accesses {
			u, ok := byKey[a.Key]
			if !ok {
				u = &rbac.Usage{AccessKey: a.Key, FirstSeen: at, LastSeen: at}
				byKey[a.Key] = u
			}
			u.Count++
			u.Groups = append(u.Groups, a.Groups...)
		}
		var deltas []rbac.Usage
		for _, u := range byKey {
			// Every access comes from one event, so every group is common.
			u.Groups = slices.Compact(slices.Sorted(slices.Values(u.Groups)))
			u.CommonGroups = slices.Clone(u.Groups)
			deltas = append(deltas, *u)
		}
		w := rbac.Window{Cluster: cluster, ClusterUID: "uid", Start: at, End: at, EventsSeen: 1, EventsCounted: 1, Sources: []string{"webhook"}}
		var rows [][]rbac.Usage
		sa, born := audit.Born(ev)
		for i, s := range writers {
			if born {
				if err := s.RecordBirths(ctx, cluster, "uid", []rbac.Birth{{Namespace: sa.Namespace, Name: sa.Name, At: at}}); err != nil {
					t.Fatalf("birth of %s into %s: %v", sa, targets[i], err)
				}
				if got, err := readers[i].Births(ctx, cluster); err != nil || len(got) != 1 || got[0].Name != sa.Name {
					t.Fatalf("births in %s: %v, %v; want %s", targets[i], got, err, sa)
				}
			}
			if err := s.Flush(ctx, deltas, w, rbac.Cursor{Source: "webhook", Position: []byte("1")}); err != nil {
				t.Fatalf("flush into %s: %v", targets[i], err)
			}
			us, _, err := readers[i].Usage(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			if len(us) != len(deltas) {
				t.Fatalf("%s holds %d rows of %d", targets[i], len(us), len(deltas))
			}
			rows = append(rows, us)
		}
		for i := 1; i < len(rows); i++ {
			if !reflect.DeepEqual(rows[i], rows[0]) {
				t.Fatalf("%s and %s differ:\n%+v\n%+v", targets[0], targets[i], rows[0], rows[i])
			}
		}
	})
}

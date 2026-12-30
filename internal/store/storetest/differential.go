package storetest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// Strings the differential test draws names from: mixed case, letters that
// are not ASCII, a space and a quote, the escaped keys of audit.Text, and a
// URL too long for a Postgres index.
var (
	names = []string{"", "a", "A", "b", "B", "_x", "System", "system:node", "données", "Ärger", "ресурс", "日本", "a b", `q"uote`, "%FF", "a%00b"}
	urls  = []string{"/api", "/api/v1", "/api/%FF", "/api/%FE", "/api/%00", "/openapi/%C3(", "/api/café", "/" + strings.Repeat("long/", 600)}
)

// StoresAgree applies 200 random sequences of flushes, cursor moves,
// exception writes, RBAC reads and births to two stores, each sequence to a
// cluster of its own, and after each sequence compares what they return: usage,
// window, cursors, exceptions, the history, the births and the cluster list, in
// the same order.
func StoresAgree(t *testing.T, newA, newB NewDB) {
	ctx := context.Background()
	targets := [2]string{newA(t), newB(t)}
	var writers [2]store.Writer
	var readers [2]store.Reader
	var exceptions [2]store.ExceptionWriter
	for i, target := range targets {
		writers[i] = open(t, target)
		r, err := store.OpenReadOnly(target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		readers[i] = r
		x, err := store.OpenExceptionWriter(target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { x.Close() })
		exceptions[i] = x
	}
	rng := rand.New(rand.NewPCG(10, 6))
	pick := func(list []string) string { return list[rng.IntN(len(list))] }
	both := func(what string, do func(i int) error) {
		t.Helper()
		var errs [2]error
		for i := range errs {
			errs[i] = do(i)
		}
		if (errs[0] == nil) != (errs[1] == nil) {
			t.Fatalf("%s: %s gives %v, %s gives %v", what, targets[0], errs[0], targets[1], errs[1])
		}
	}

	for seq := range 200 {
		cluster := fmt.Sprintf("%s-%d", pick([]string{"prod", "Prod", "PROD", "préprod", "кластер", "_dev"}), seq)
		var ids []string
		began := time.Now().Add(-3 * time.Hour)
		for step := range 1 + rng.IntN(8) {
			switch rng.IntN(9) {
			case 0:
				e := randomException(rng, pick, cluster, fmt.Sprintf("%s%d-%d", pick([]string{"a", "B", "é", "_"}), seq, step))
				ids = append(ids, e.ID)
				both("put", func(i int) error { return exceptions[i].Put(ctx, e) })
			case 1:
				if len(ids) > 0 {
					some := []string{ids[rng.IntN(len(ids))], ids[rng.IntN(len(ids))]}
					both("delete", func(i int) error { _, err := exceptions[i].Delete(ctx, cluster, some...); return err })
				}
			case 2:
				from, to := pick(sources), pick(sources)
				both("move cursor", func(i int) error { return writers[i].MoveCursor(ctx, cluster, from, to) })
			case 3, 4:
				// Most reads are watched. Some come after an unread stretch, and
				// some began before the one before them.
				began = began.Add([]time.Duration{5 * time.Minute, 5 * time.Minute, 30 * time.Minute, -time.Minute}[rng.IntN(4)])
				r := store.RBACRead{Snapshot: randomRBAC(rng, pick, cluster), ClusterUID: fmt.Sprintf("uid-%d", seq), Began: began,
					Gap: rbac.GapFor(5 * time.Minute), Publish: rng.IntN(2) == 0}
				var results [2]store.ReadResult
				both("observe", func(i int) error {
					o := writers[i].Observe(ctx, r)
					results[i] = o.Result
					return errors.Join(o.History, o.Snapshot)
				})
				if results[0] != results[1] {
					t.Fatalf("read %d of cluster %q: %s is %s, %s is %s", step, cluster, targets[0], results[0], targets[1], results[1])
				}
			case 5:
				at := map[[2]string]time.Time{}
				for range rng.IntN(6) {
					at[[2]string{pick(names), pick(names)}] = t0.Add(time.Duration(rng.IntN(60)) * time.Second)
				}
				var births []rbac.Birth
				for k, t := range at {
					births = append(births, rbac.Birth{Namespace: k[0], Name: k[1], At: t})
				}
				both("births", func(i int) error { return writers[i].RecordBirths(ctx, cluster, fmt.Sprintf("uid-%d", seq), births) })
			default:
				deltas, w, c := randomFlush(rng, pick, cluster, seq)
				both("flush", func(i int) error { return writers[i].Flush(ctx, deltas, w, c) })
			}
		}
		var got [2]any
		var checked [2]time.Time
		for i := range got {
			us, w, err := readers[i].Usage(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			win, err := writers[i].Window(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			cursors, err := writers[i].Cursors(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			es, err := readers[i].Exceptions(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			clusters, err := readers[i].Clusters(ctx)
			if err != nil {
				t.Fatal(err)
			}
			h, _, found, err := readers[i].History(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			births, err := readers[i].Births(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			checked[i], h.CheckedAt = h.CheckedAt, time.Time{}
			got[i] = []any{us, w, win, cursors, es, clusters, found, ranked(h), births}
		}
		if checked[0].Sub(checked[1]).Abs() > 10*time.Second {
			t.Fatalf("sequence %d: the history was checked at %v and %v", seq, checked[0], checked[1])
		}
		if !reflect.DeepEqual(got[0], got[1]) {
			t.Fatalf("sequence %d, cluster %q:\n%s:\n %+v\n%s:\n %+v", seq, cluster, targets[0], got[0], targets[1], got[1])
		}
	}
}

// ranked is h with the reads that date it numbered in their order, since each
// store dates them by its own clock. The objects' own times stay.
func ranked(h rbac.History) rbac.History {
	dates := []*rbac.Date{&h.From, &h.Unbroken}
	for _, o := range h.Objects {
		for i := range o.Dated {
			if o.Dated[i].Since.By != rbac.ByOwn {
				dates = append(dates, &o.Dated[i].Since)
			}
		}
	}
	var times []time.Time
	for _, d := range dates {
		times = append(times, d.At)
	}
	slices.SortFunc(times, time.Time.Compare)
	times = slices.Compact(times)
	for _, d := range dates {
		d.At = time.Unix(int64(slices.Index(times, d.At)), 0)
	}
	return h
}

// randomRBAC is a small cluster whose objects come, go, change and are
// written without a change.
func randomRBAC(rng *rand.Rand, pick func([]string) string, cluster string) store.Snapshot {
	s := store.Snapshot{Cluster: cluster}
	meta := func(name, field string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: "données", Name: name, UID: types.UID(fmt.Sprintf("%s-%d", name, rng.IntN(8)/7)),
			ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(t0.Add(time.Duration(rng.IntN(3))*time.Hour), field)}}
	}
	for _, name := range []string{"a", "B", "ресурс"} {
		if rng.IntN(5) > 0 {
			rule := rbacv1.PolicyRule{Verbs: []string{"get", "list", "Get"}[:1+rng.IntN(3)], APIGroups: []string{""}, Resources: []string{pick(names), pick(names)}}
			s.RBAC.Roles = append(s.RBAC.Roles, rbacv1.Role{ObjectMeta: meta(name, "rules"), Rules: []rbacv1.PolicyRule{rule}})
		}
		if rng.IntN(5) > 0 {
			subjects := []rbacv1.Subject{{Kind: "User", Name: "a\x00<b>"}, {Kind: "Group", Name: pick(names)}}[:rng.IntN(3)]
			s.RBAC.RoleBindings = append(s.RBAC.RoleBindings, rbacv1.RoleBinding{ObjectMeta: meta(name, "subjects"), Subjects: subjects})
		}
	}
	return s
}

var sources = []string{"webhook", "Webhook", "file:/var/log/audit.log", "file:/Ärger/audit.log", "eks:prod/eu-west-1"}

// randomFlush returns the deltas, window delta and cursor of one flush. A
// key may come twice, as two flushes of it would.
func randomFlush(rng *rand.Rand, pick func([]string) string, cluster string, seq int) ([]rbac.Usage, rbac.Window, rbac.Cursor) {
	at := func() time.Time {
		if rng.IntN(5) == 0 {
			return time.Time{}
		}
		return t0.Add(time.Duration(rng.IntN(600)) * time.Second)
	}
	groups := func() []string {
		var out []string
		for _, g := range []string{"system:authenticated", "Ops", "ops", "группа"} {
			if rng.IntN(2) == 0 {
				out = append(out, g)
			}
		}
		return out
	}
	var deltas []rbac.Usage
	for range rng.IntN(12) {
		k := rbac.AccessKey{Cluster: cluster, Subject: rbac.Subject{Kind: []rbac.SubjectKind{rbac.KindServiceAccount, rbac.KindUser, rbac.KindGroup}[rng.IntN(3)],
			Namespace: pick(names), Name: pick(names)}, Verb: pick([]string{"get", "list", "GET", "watch"})}
		if rng.IntN(3) == 0 {
			k.NonResourceURL = pick(urls)
		} else {
			k.APIGroup, k.Resource, k.Subresource, k.Namespace, k.Name = pick(names), pick(names), pick(names), pick(names), pick(names)
		}
		first := at()
		deltas = append(deltas, rbac.Usage{AccessKey: k, Count: 1 + rng.Int64N(5), FirstSeen: first, LastSeen: first.Add(time.Duration(rng.IntN(60)) * time.Second),
			Groups: groups(), CommonGroups: groups()})
		if rng.IntN(6) == 0 {
			again := deltas[len(deltas)-1]
			again.Count, again.Groups = 1, groups()
			deltas = append(deltas, again)
		}
	}
	w := rbac.Window{Cluster: cluster, ClusterUID: fmt.Sprintf("uid-%d", seq), Start: at(), End: at(), Settled: at(),
		EventsSeen: rng.Int64N(100), EventsCounted: rng.Int64N(100), EventsDenied: rng.Int64N(3), EventsMalformed: rng.Int64N(3),
		EventsDuplicate: rng.Int64N(3), EventsReceived: rng.Int64N(100), EventsUndecided: rng.Int64N(3), EventsUnauthenticated: rng.Int64N(3),
		EventsTruncated: rng.Int64N(3), WebhookBatches: rbac.WebhookBatches{Received: rng.Int64N(5), Rejected: rng.Int64N(2), Throttled: rng.Int64N(2)}}
	for range rng.IntN(3) {
		w.Sources = append(w.Sources, pick(sources))
	}
	for range rng.IntN(3) {
		w.Gaps = append(w.Gaps, rbac.Gap{From: at(), To: at(), Class: pick([]string{"", "verb:get"}), Msg: pick([]string{"lost", "Lost", "quiet"}), Quiet: rng.IntN(3) == 0})
	}
	for range rng.IntN(2) {
		w.AuditPolicies = append(w.AuditPolicies, rbac.AuditPolicy{First: at(), Last: at(), Policy: pick([]string{`{"rules":[]}`, `{"rules":[{"level":"None"}]}`, "Ä"})})
	}
	for range rng.IntN(3) {
		w.NamedResources = append(w.NamedResources, rbac.NamedResource{APIGroup: pick(names), Resource: pick(names), Since: at()})
	}
	for range rng.IntN(3) {
		if w.Seen == nil {
			w.Seen = map[string]rbac.Span{}
		}
		w.Seen[pick([]string{"verb:get", "verb:list", "Verb:get"})] = rbac.Span{First: at(), Last: at()}
	}
	c := rbac.Cursor{Source: pick(sources)}
	if rng.IntN(4) > 0 {
		c.Position = []byte{byte(rng.IntN(256)), 0, byte(rng.IntN(256))}
	}
	for range rng.IntN(3) {
		c.Pending = append(c.Pending, pick(names))
	}
	return deltas, w, c
}

func randomException(rng *rand.Rand, pick func([]string) string, cluster, id string) rbac.Exception {
	name := func() string {
		return pick(slices.DeleteFunc(slices.Clone(names), func(s string) bool { return s == "" }))
	}
	ns := name()
	e := exception(id, rbac.BindingScope(), time.Time{})
	e.Cluster = cluster
	e.Subject = rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ns, Name: name()}
	e.Binding = rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: ns, Name: name()}
	e.Role = rbac.ObjectRef{Kind: rbac.KindRole, Namespace: ns, Name: name()}
	switch rng.IntN(3) {
	case 0:
		e.Scope, _ = rbac.RuleScope(rng.IntN(3))
	case 1:
		e.Scope, _ = rbac.PermissionScope(rng.IntN(3), pick([]string{"get", "list"}), pick(names), name(), "")
	}
	if rng.IntN(2) == 0 {
		e.Until = t0.Add(time.Duration(1+rng.IntN(30)) * 24 * time.Hour)
	}
	e.CreatedAt = t0.Add(time.Duration(rng.IntN(3)) * time.Second)
	e.Reason = pick([]string{"", "monthly backup", "Rückfall", "quarterly"})
	return e
}

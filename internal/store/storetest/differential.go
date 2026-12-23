package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// Strings the differential test draws names from: mixed case, letters that
// are not ASCII, a space and a quote, the escaped keys of audit.Text, and a
// URL too long for a Postgres index.
var (
	names = []string{"", "a", "A", "b", "B", "_x", "System", "system:node", "données", "Ärger", "ресурс", "日本", "a b", `q"uote`, "%FF", "a%00b"}
	urls  = []string{"/api", "/api/v1", "/api/%FF", "/api/%FE", "/api/%00", "/openapi/%C3(", "/api/café", "/" + strings.Repeat("long/", 600)}
)

// StoresAgree applies 200 random sequences of flushes, cursor moves and
// exception writes to two stores, each sequence to a cluster of its own, and
// after each sequence compares what they return: usage, window, cursors,
// exceptions and the cluster list, in the same order.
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
		for step := range 1 + rng.IntN(8) {
			switch rng.IntN(6) {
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
			default:
				deltas, w, c := randomFlush(rng, pick, cluster, seq)
				both("flush", func(i int) error { return writers[i].Flush(ctx, deltas, w, c) })
			}
		}
		var got [2]any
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
			got[i] = []any{us, w, win, cursors, es, clusters}
		}
		if !reflect.DeepEqual(got[0], got[1]) {
			t.Fatalf("sequence %d, cluster %q:\n%s:\n %+v\n%s:\n %+v", seq, cluster, targets[0], got[0], targets[1], got[1])
		}
	}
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

package rbac

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const quarterPast = 15 * time.Minute

// minute is a time of the tests, in minutes after the first read.
func minute(m int) time.Time {
	return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC).Add(time.Duration(m) * time.Minute)
}

func dated(by DatedBy, m int) Date { return Date{At: minute(m), By: by} }

func ownAt(m int) OwnTime { return OwnTime{Changed: minute(m), Known: true} }

var (
	grows  = ObjectRef{Kind: KindRole, Namespace: "demo", Name: "grows"}
	joined = ObjectRef{Kind: KindRoleBinding, Namespace: "demo", Name: "joined"}
)

func pods(verbs ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{Verbs: verbs, APIGroups: []string{""}, Resources: []string{"pods"}}
}

func role(own OwnTime, rules ...rbacv1.PolicyRule) ReadObject {
	return ReadObject{Ref: grows, UID: "1", Own: own, Part: Part{Rules: rules}}
}

// readAt is a collector's read. Its own date is its time.
func readAt(m int, objects ...ReadObject) Read {
	return Read{Began: minute(m), New: dated(ByRead, m), Objects: objects}
}

// folded folds reads as a collector with a refresh of 5 minutes does, through
// the stored form of the history each time.
func folded(t *testing.T, h History, reads ...Read) History {
	t.Helper()
	for _, r := range reads {
		before := body(t, h)
		next := Fold(h, r, h.Watched(r.Began, GapFor(5*time.Minute)))
		if after := body(t, h); after != before {
			t.Fatalf("Fold changed the history it was given:\n%s\n%s", before, after)
		}
		h = next
		h.Objects = nil
		if err := json.Unmarshal([]byte(body(t, next)), &h.Objects); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func body(t *testing.T, h History) string {
	t.Helper()
	b, err := json.Marshal(h.Objects)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// One case or more for each rule of docs/plan.md, "The fold". An object is
// the role demo/grows, and its atoms are verbs on pods.
func TestFold(t *testing.T) {
	old := ownAt(-600)
	unknown := OwnTime{Changed: minute(-600)}
	other := role(old, pods("get"))
	other.UID = "2"
	for _, tc := range []struct {
		name  string
		reads []Read
		want  map[string]Date // of the last read; a verb left out is not in the history
	}{
		{"1: the first read dates by the object's own time", []Read{readAt(0, role(old, pods("get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByOwn, -600)}},
		{"1: and by itself when that is not known", []Read{readAt(0, role(unknown, pods("get")))},
			map[string]Date{"get": dated(ByRead, 0)}},
		{"1: an own time after the read, by a database clock that is behind, stays", []Read{readAt(0, role(ownAt(2), pods("get")))},
			map[string]Date{"get": dated(ByOwn, 2)}},

		{"2: an object the history lacks", []Read{readAt(0), readAt(5, role(old, pods("get")))},
			map[string]Date{"get": dated(ByRead, 5)}},
		{"2: the same after an unread stretch, whatever its own time", []Read{readAt(0), readAt(60, role(ownAt(30), pods("get")))},
			map[string]Date{"get": dated(ByRead, 60)}},
		{"2: another object under the name", []Read{readAt(0, role(old, pods("get"))), readAt(5, other)},
			map[string]Date{"get": dated(ByRead, 5)}},
		{"2: the same after an unread stretch", []Read{readAt(0, role(old, pods("get"))), readAt(60, other)},
			map[string]Date{"get": dated(ByRead, 60)}},

		{"3: an atom the history lacks", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(ownAt(3), pods("get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByRead, 5)}},
		{"3: one at each read", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(old, pods("get", "list"))), readAt(10, role(old, pods("watch", "get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByRead, 5), "watch": dated(ByRead, 10)}},

		{"4: an atom that is gone leaves", []Read{readAt(0, role(old, pods("get", "list"))), readAt(5, role(old, pods("get")))},
			map[string]Date{"get": dated(ByOwn, -600)}},
		{"4: and is new when it is back", []Read{readAt(0, role(old, pods("get", "list"))), readAt(5, role(old, pods("get"))), readAt(10, role(old, pods("get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByRead, 10)}},
		{"4: so does the last one, and an object", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(old)), readAt(10, role(old, pods("get"))), readAt(15)},
			map[string]Date{}},
		{"4: an object that is back is new", []Read{readAt(0, role(old, pods("get"))), readAt(5), readAt(10, role(old, pods("get")))},
			map[string]Date{"get": dated(ByRead, 10)}},
		{"4: gone in an unread stretch, and back at a watched read", []Read{readAt(0, role(old, pods("get"))), readAt(60), readAt(65, role(old, pods("get")))},
			map[string]Date{"get": dated(ByRead, 65)}},

		{"5: an own time that moved, as by a label", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(ownAt(3), pods("get")))},
			map[string]Date{"get": dated(ByOwn, -600)}},
		{"5: one that went back or vanished", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(ownAt(-900), pods("get"))), readAt(10, role(unknown, pods("get")))},
			map[string]Date{"get": dated(ByOwn, -600)}},

		{"6: the own time vouches for an object that did not change", []Read{readAt(0, role(old, pods("get", "list"))), readAt(60, role(old, pods("list"), pods("get")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByOwn, -600)}},
		{"6: each atom keeps its own date", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(ownAt(3), pods("get", "list"))), readAt(60, role(ownAt(3), pods("get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByRead, 5)}},
		{"6: the own time to match is that of the last read, not the first", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(ownAt(3), pods("get"))), readAt(60, role(old, pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},

		{"7: the own time moved", []Read{readAt(0, role(old, pods("get"))), readAt(60, role(ownAt(30), pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},
		{"7: it went back", []Read{readAt(0, role(old, pods("get"))), readAt(60, role(ownAt(-900), pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},
		{"7: it vanished", []Read{readAt(0, role(old, pods("get"))), readAt(60, role(unknown, pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},
		{"7: it was not known before", []Read{readAt(0, role(unknown, pods("get"))), readAt(60, role(old, pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},
		{"7: it was never known", []Read{readAt(0, role(unknown, pods("get"))), readAt(60, role(unknown, pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},
		{"7: it is the stored one, and an atom is new", []Read{readAt(0, role(old, pods("get"))), readAt(60, role(old, pods("get", "list")))},
			map[string]Date{"get": dated(ByUnread, 60), "list": dated(ByUnread, 60)}},
		{"7: it is the stored one, and an atom is gone", []Read{readAt(0, role(old, pods("get", "list"))), readAt(60, role(old, pods("get")))},
			map[string]Date{"get": dated(ByUnread, 60)}},

		{"8: a date after a watched read comes down to it", []Read{readAt(0, role(ownAt(20), pods("get"))), readAt(5, role(ownAt(20), pods("get")))},
			map[string]Date{"get": dated(ByRead, 5)}},
		{"8: a clock set back brings down what is later and nothing else", []Read{readAt(0, role(old, pods("get"))), readAt(5, role(old, pods("get", "list"))), readAt(2, role(old, pods("get", "list")))},
			map[string]Date{"get": dated(ByOwn, -600), "list": dated(ByRead, 2)}},
		{"8: also for an object dated again", []Read{readAt(0), readAt(5, role(old, pods("get"))), readAt(2, role(ownAt(1), pods("get")))},
			map[string]Date{"get": dated(ByUnread, 2)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := folded(t, History{}, tc.reads...)
			for _, v := range []string{"get", "list", "watch"} {
				want, ok := tc.want[v]
				if !ok {
					want = Date{By: ByNone}
				}
				if got := h.Held(grows, ResourceAtom{Verb: v, Resource: "pods"}); got != want {
					t.Errorf("%s is held since %v, want %v", v, got, want)
				}
			}
		})
	}
}

// From, Unbroken and CheckedAt after each of a row of reads.
func TestHistoryTimes(t *testing.T) {
	h := History{}
	for _, tc := range []struct{ read, from, unbroken int }{
		{0, 0, 0}, {5, 0, 0}, {60, 0, 60}, {65, 0, 60}, {30, 0, 30}, // the clock was set back at the last
		{-10, -10, -10},
	} {
		h.Gap = quarterPast
		h = folded(t, h, readAt(tc.read))
		want := History{From: dated(ByRead, tc.from), Unbroken: dated(ByRead, tc.unbroken), CheckedAt: minute(tc.read), Gap: quarterPast, Objects: []ObjectHistory{}}
		if !reflect.DeepEqual(h, want) {
			t.Errorf("after the read at %d: %+v, want %+v", tc.read, h, want)
		}
	}
}

func TestWatched(t *testing.T) {
	h := folded(t, History{}, readAt(0))
	for _, tc := range []struct {
		refresh, after time.Duration
		want           bool
	}{
		{5 * time.Minute, 0, true},
		{5 * time.Minute, 15*time.Minute + 30*time.Second, true}, // two lists failed
		{5 * time.Minute, 17*time.Minute + 30*time.Second, true},
		{5 * time.Minute, 17*time.Minute + 31*time.Second, false},
		{5 * time.Minute, -time.Second, false}, // the history is dated after the read
		{30 * time.Minute, time.Hour, true},
		{30 * time.Minute, time.Hour + time.Second, false},
		{2 * time.Hour, 2 * time.Hour, false},
	} {
		if got := h.Watched(minute(0).Add(tc.after), GapFor(tc.refresh)); got != tc.want {
			t.Errorf("refresh %s, a read %s after the last: watched %v, want %v", tc.refresh, tc.after, got, tc.want)
		}
	}
	if h.Watched(minute(0).Add(2*time.Hour), day) {
		t.Error("a gap of a day must count as an hour")
	}
	if (History{}).Watched(minute(0), time.Hour) {
		t.Error("nothing came before the first read")
	}
}

// The sequence the review ran on kind: a read, a label by server-side apply,
// a rule by kubectl apply, and the same file server-side, which takes the
// time of the rule away. The role's own time is then after the last read and
// before the rule.
func TestOwnTimeSetBackInAnUnreadStretchDatesNothing(t *testing.T) {
	second := func(s int) time.Time { return time.Date(2026, 12, 23, 19, 11, s, 0, time.UTC) }
	list := func(began time.Time, labelled time.Time, rules ...rbacv1.PolicyRule) Read {
		m := metav1.ObjectMeta{Namespace: "demo", Name: "grows", UID: "1", CreationTimestamp: metav1.NewTime(second(0)),
			ManagedFields: []metav1.ManagedFieldsEntry{
				entry(labelled, `{"f:metadata":{"f:labels":{}},"f:rules":{}}`), entry(time.Time{}, `{"f:rules":{}}`)}}
		return ReadOf(Snapshot{Roles: []rbacv1.Role{{ObjectMeta: m, Rules: rules}}}, began, Date{At: began, By: ByRead})
	}
	back := second(8).Add(72 * time.Hour)
	h := folded(t, History{}, list(second(8), second(0), pods("get")), list(back, second(11), pods("get"), pods("list")))
	for _, v := range []string{"get", "list"} {
		if got, want := h.Held(grows, ResourceAtom{Verb: v, Resource: "pods"}), (Date{At: back, By: ByUnread}); got != want {
			t.Errorf("%s is held since %v, want %v: the rule was added at 19:11:14", v, got, want)
		}
	}
}

func entry(at time.Time, fields string) metav1.ManagedFieldsEntry {
	e := metav1.ManagedFieldsEntry{Manager: "kubectl", FieldsV1: &metav1.FieldsV1{}}
	e.FieldsV1.SetRawString(fields)
	if !at.IsZero() {
		e.Time = &metav1.Time{Time: at}
	}
	return e
}

func TestOwnTimeOf(t *testing.T) {
	for _, tc := range []struct {
		name    string
		created int
		fields  []metav1.ManagedFieldsEntry
		want    OwnTime
	}{
		{"no managedFields", 0, nil, OwnTime{Changed: minute(0)}},
		{"emptied", 0, []metav1.ManagedFieldsEntry{{}}, OwnTime{Changed: minute(0)}},
		{"the latest entry counts, whoever wrote it", 0, []metav1.ManagedFieldsEntry{
			entry(minute(3), `{"f:metadata":{}}`), entry(minute(1), `{"f:rules":{}}`)}, ownAt(3)},
		{"created after a time carried over from a saved copy", 5, []metav1.ManagedFieldsEntry{entry(minute(1), `{"f:rules":{}}`)}, ownAt(5)},
		{"no time on the owner of the rules", 0, []metav1.ManagedFieldsEntry{
			entry(minute(3), `{"f:metadata":{}}`), entry(time.Time{}, `{"f:rules":{}}`)}, OwnTime{Changed: minute(3)}},
		{"an annotation named rules is not the rules", 0, []metav1.ManagedFieldsEntry{
			entry(minute(3), `{"f:metadata":{"f:annotations":{"f:rules":{}}}}`)}, OwnTime{Changed: minute(3)}},
		{"fields that are not JSON", 0, []metav1.ManagedFieldsEntry{entry(minute(3), `f:rules`)}, OwnTime{Changed: minute(3)}},
	} {
		m := metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(minute(tc.created).In(time.FixedZone("", 3600))), ManagedFields: tc.fields}
		if got := OwnTimeOf(&m, "rules"); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// A read of a report or of a file has no time to give. What it finds new is
// later than any window's start.
func TestReadWithNoTime(t *testing.T) {
	stored := folded(t, History{}, readAt(0, role(ownAt(-600), pods("get"))))
	get, list := ResourceAtom{Verb: "get", Resource: "pods"}, ResourceAtom{Verb: "list", Resource: "pods"}
	reader := func(m int, o ReadObject) Read {
		return Read{Began: minute(m), New: Date{By: ByReader}, Objects: []ReadObject{o}}
	}
	for _, tc := range []struct {
		name      string
		h         History
		r         Read
		get, list Date
		unbroken  Date
	}{
		{"a watched read", stored, reader(5, role(ownAt(3), pods("get", "list"))), dated(ByOwn, -600), Date{By: ByReader}, dated(ByRead, 0)},
		{"the end of an unread stretch, vouched for", stored, reader(60, role(ownAt(-600), pods("get"))), dated(ByOwn, -600), Date{By: ByNone}, Date{By: ByReader}},
		{"and not", stored, reader(60, role(ownAt(3), pods("get", "list"))), Date{By: ByReader}, Date{By: ByReader}, Date{By: ByReader}},
		{"no history", History{}, reader(60, role(ownAt(3), pods("get", "list"))), dated(ByOwn, 3), dated(ByOwn, 3), Date{By: ByReader}},
		{"a file", History{}, Read{New: Date{By: ByNone}, Objects: []ReadObject{role(ownAt(3), pods("get", "list"))}}, dated(ByOwn, 3), dated(ByOwn, 3), Date{By: ByNone}},
		{"a file without managedFields", History{}, Read{New: Date{By: ByNone}, Objects: []ReadObject{role(OwnTime{Changed: minute(-600)}, pods("get", "list"))}},
			Date{By: ByNone}, Date{By: ByNone}, Date{By: ByNone}},
	} {
		h := folded(t, tc.h, tc.r)
		if g, l := h.Held(grows, get), h.Held(grows, list); g != tc.get || l != tc.list || h.Unbroken != tc.unbroken {
			t.Errorf("%s: get since %v, list since %v, unbroken since %v, want %v, %v and %v", tc.name, g, l, h.Unbroken, tc.get, tc.list, tc.unbroken)
		}
	}

	// A collector's next read gives such an atom a time.
	h := folded(t, stored, reader(5, role(ownAt(3), pods("get", "list"))), readAt(10, role(ownAt(3), pods("get", "list"))))
	if got := h.Held(grows, list); got != dated(ByRead, 10) {
		t.Errorf("list since %v, want the collector's read", got)
	}
}

// The rows of docs/plan.md, "What gets a date": an object is read, changed and
// read again. The atoms in fresh have the date of the second read, and every
// other atom of it keeps its date.
func TestWhatGetsADate(t *testing.T) {
	rule := func(verb, group, resource string, names ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: []string{verb}, APIGroups: []string{group}, Resources: []string{resource}, ResourceNames: names}
	}
	url := func(verb, url string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: []string{verb}, NonResourceURLs: []string{url}}
	}
	rules := func(r ...rbacv1.PolicyRule) Part { return Part{Rules: r} }
	subjects := func(s ...rbacv1.Subject) Part { return Part{Subjects: s} }
	account := func(ns, name string) rbacv1.Subject {
		return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
	}
	named := func(verb, resource, name string) Atom {
		return ResourceAtom{Verb: verb, Resource: resource, Named: true, Name: name}
	}
	wide := rbacv1.PolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{"", "apps"}, Resources: []string{"pods", "deployments"}}
	wider := wide
	wider.Verbs, wider.Resources = []string{"list", "watch", "get"}, []string{"pods", "deployments", "daemonsets"}
	everyBinding := ObjectRef{Kind: KindClusterRoleBinding, Name: "all"}

	for _, tc := range []struct {
		name          string
		ref           ObjectRef
		before, after Part
		kept, fresh   []Atom
		gone          []Atom
	}{
		{name: "rules in another order, one twice, one split in two", ref: grows, before: rules(pods("get", "list"), rule("get", "", "secrets")),
			after: rules(rule("get", "", "secrets"), pods("list"), pods("get"), pods("list")),
			kept:  []Atom{ResourceAtom{Verb: "get", Resource: "pods"}, ResourceAtom{Verb: "list", Resource: "pods"}, ResourceAtom{Verb: "get", Resource: "secrets"}}},
		{name: "a verb and a resource added", ref: grows, before: rules(wide), after: rules(wider),
			kept: []Atom{ResourceAtom{Verb: "get", Resource: "pods"}, ResourceAtom{Verb: "list", APIGroup: "apps", Resource: "deployments"}},
			fresh: []Atom{ResourceAtom{Verb: "watch", Resource: "pods"}, ResourceAtom{Verb: "watch", APIGroup: "apps", Resource: "deployments"},
				ResourceAtom{Verb: "get", APIGroup: "apps", Resource: "daemonsets"}, ResourceAtom{Verb: "watch", Resource: "daemonsets"}}},
		{name: "a verb and a resource removed", ref: grows, before: rules(wider), after: rules(wide),
			kept: []Atom{ResourceAtom{Verb: "get", Resource: "pods"}, ResourceAtom{Verb: "list", APIGroup: "apps", Resource: "deployments"}},
			gone: []Atom{ResourceAtom{Verb: "watch", Resource: "pods"}, ResourceAtom{Verb: "get", Resource: "daemonsets"}}},
		{name: "a wildcard replaced by what was used", ref: grows, before: rules(rule("get", "", "*")), after: rules(pods("get")),
			fresh: []Atom{ResourceAtom{Verb: "get", Resource: "pods"}}, gone: []Atom{ResourceAtom{Verb: "get", Resource: "*"}}},
		{name: "a name added", ref: grows, before: rules(rule("get", "", "secrets", "a")), after: rules(rule("get", "", "secrets", "a", "b")),
			kept: []Atom{named("get", "secrets", "a")}, fresh: []Atom{named("get", "secrets", "b")}},
		{name: "names where there were none", ref: grows, before: rules(rule("get", "", "secrets")), after: rules(rule("get", "", "secrets", "a")),
			fresh: []Atom{named("get", "secrets", "a")}, gone: []Atom{ResourceAtom{Verb: "get", Resource: "secrets"}}},
		{name: "names lost", ref: grows, before: rules(rule("get", "", "secrets", "a")), after: rules(rule("get", "", "secrets")),
			fresh: []Atom{ResourceAtom{Verb: "get", Resource: "secrets"}}, gone: []Atom{named("get", "secrets", "a")}},
		{name: `resourceNames [""] dropped, which widens the rule`, ref: grows, before: rules(rule("get", "", "secrets", "")), after: rules(rule("get", "", "secrets")),
			fresh: []Atom{ResourceAtom{Verb: "get", Resource: "secrets"}}, gone: []Atom{named("get", "secrets", "")}},
		{name: `a rule beside one with resourceNames [""]`, ref: grows, before: rules(rule("get", "", "secrets", "")), after: rules(rule("get", "", "secrets", ""), rule("get", "", "secrets")),
			kept: []Atom{named("get", "secrets", "")}, fresh: []Atom{ResourceAtom{Verb: "get", Resource: "secrets"}}},
		{name: "an empty resource against an empty URL", ref: grows, before: rules(rule("get", "", "")), after: rules(rule("get", "", ""), url("get", "")),
			kept: []Atom{ResourceAtom{Verb: "get"}}, fresh: []Atom{URLAtom{Verb: "get"}}},
		{name: "a URL added", ref: grows, before: rules(url("get", "/healthz")), after: rules(url("get", "/healthz"), url("get", "/healthz*")),
			kept: []Atom{URLAtom{"get", "/healthz"}}, fresh: []Atom{URLAtom{"get", "/healthz*"}}},
		{name: "other spellings", ref: grows, before: rules(pods("get")), after: rules(pods("get", "Get"), rule("get", "core", "pods")),
			kept: []Atom{ResourceAtom{Verb: "get", Resource: "pods"}}, fresh: []Atom{ResourceAtom{Verb: "Get", Resource: "pods"}, ResourceAtom{Verb: "get", APIGroup: "core", Resource: "pods"}}},
		{name: "two verbs written as one", ref: grows, before: rules(pods("get,list")), after: rules(pods("get,list", "watch")),
			kept: []Atom{ResourceAtom{Verb: "get,list", Resource: "pods"}}, fresh: []Atom{ResourceAtom{Verb: "watch", Resource: "pods"}},
			gone: []Atom{ResourceAtom{Verb: "get", Resource: "pods"}, ResourceAtom{Verb: "list", Resource: "pods"}}},
		{name: "a subject added", ref: joined, before: subjects(account("demo", "joined")), after: subjects(account("demo", "late"), account("demo", "joined")),
			kept: []Atom{sa("demo", "joined")}, fresh: []Atom{sa("demo", "late")}},
		{name: "one spelled twice, and one the authorizer ignores", ref: joined, before: subjects(account("", "joined")),
			after: subjects(account("demo", "joined"), account("", "joined"), rbacv1.Subject{Kind: "serviceaccount", Name: "late"}, rbacv1.Subject{Kind: rbacv1.UserKind, Name: "joined"}),
			kept:  []Atom{sa("demo", "joined")}, fresh: []Atom{user("joined")}, gone: []Atom{sa("demo", "late"), sa("", "late")}},
		{name: "a ServiceAccount with no namespace, cluster-wide", ref: everyBinding, before: subjects(account("", "x")), after: subjects(account("", "x"), account("demo", "x")),
			fresh: []Atom{sa("demo", "x")}, gone: []Atom{sa("", "x")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object := func(p Part) ReadObject { return ReadObject{Ref: tc.ref, UID: "1", Own: ownAt(-600), Part: p} }
			h := folded(t, History{}, readAt(0, object(tc.before)), readAt(5, object(tc.after)))
			for range 2 {
				for atoms, want := range map[*[]Atom]Date{&tc.kept: dated(ByOwn, -600), &tc.fresh: dated(ByRead, 5), &tc.gone: {By: ByNone}} {
					for _, a := range *atoms {
						if got := h.Held(tc.ref, a); got != want {
							t.Errorf("%#v is held since %v, want %v", a, got, want)
						}
					}
				}
				h = folded(t, h, readAt(10, object(tc.after))) // changes nothing
			}
		})
	}
}

// The controller writes a child's rule into its parent. That rule is new in
// the parent at the read that finds it there, not at the child's.
func TestAggregatedRoleIsDatedAsRead(t *testing.T) {
	meta := metav1.ObjectMeta{UID: "1", ManagedFields: []metav1.ManagedFieldsEntry{entry(minute(-600), `{"f:rules":{}}`)}}
	list := func(m int, child, parent []rbacv1.PolicyRule) Read {
		c, p := rbacv1.ClusterRole{ObjectMeta: meta, Rules: child}, rbacv1.ClusterRole{ObjectMeta: meta, Rules: parent, AggregationRule: &rbacv1.AggregationRule{}}
		c.Name, p.Name = "child", "admin"
		return ReadOf(Snapshot{ClusterRoles: []rbacv1.ClusterRole{c, p}}, minute(m), dated(ByRead, m))
	}
	one, two := []rbacv1.PolicyRule{pods("get")}, []rbacv1.PolicyRule{pods("get", "list")}
	h := folded(t, History{}, list(0, one, one), list(5, two, one), list(10, two, two))
	a := ResourceAtom{Verb: "list", Resource: "pods"}
	for name, want := range map[string]Date{"child": dated(ByRead, 5), "admin": dated(ByRead, 10)} {
		if got := h.Held(ObjectRef{Kind: KindClusterRole, Name: name}, a); got != want {
			t.Errorf("%s holds the rule since %v, want %v", name, got, want)
		}
	}
}

// numbered is a rule of n atoms, all on pods in n API groups.
func numbered(n int) rbacv1.PolicyRule {
	r := pods("get")
	r.APIGroups = make([]string, n)
	for i := range r.APIGroups {
		r.APIGroups[i] = fmt.Sprintf("group-%d", i)
	}
	return r
}

// A role whose lists are long means more atoms than a collector has memory
// for. One that did not change is not expanded, whatever its size.
func TestObjectAboveTheBoundIsDatedAsAWhole(t *testing.T) {
	long := make([]string, 60_000)
	for i := range long {
		long[i] = fmt.Sprint(i)
	}
	billions := rbacv1.PolicyRule{Verbs: long, APIGroups: long, Resources: long, ResourceNames: long}

	for name, tc := range map[string]struct {
		was, is rbacv1.PolicyRule
		kept    bool
	}{
		"at the bound":     {numbered(maxAtoms - 1), numbered(maxAtoms), true},
		"grows past it":    {numbered(maxAtoms), numbered(maxAtoms + 1), false},
		"shrinks below it": {numbered(maxAtoms + 1), numbered(maxAtoms), false},
		"billions":         {pods("get"), billions, false},
	} {
		t.Run(name, func(t *testing.T) {
			own := ownAt(-600)
			h := folded(t, History{}, readAt(0, role(own, tc.was)))
			if got := folded(t, h, readAt(5, role(own, tc.was))).Objects[0].Dated; len(got) != 1 || got[0].Since != dated(ByOwn, -600) {
				t.Errorf("an unchanged role has %d groups, the first since %v", len(got), got[0].Since)
			}

			watched := folded(t, h, readAt(5, role(ownAt(4), tc.is))).Objects[0].Dated
			if tc.kept {
				if len(watched) != 2 || watched[0].Since != dated(ByOwn, -600) || watched[1].Since != dated(ByRead, 5) {
					t.Errorf("%d groups, the first since %v; want the old atoms with their date and the new one", len(watched), watched[0].Since)
				}
			} else if len(watched) != 1 || watched[0].Since != dated(ByRead, 5) {
				t.Errorf("%d groups, the first since %v; want one of this read", len(watched), watched[0].Since)
			}

			// The same own time, or the unread stretch alone would date it anew.
			unread := folded(t, h, readAt(60, role(own, tc.is))).Objects[0].Dated
			if len(unread) != 1 || unread[0].Since != dated(ByUnread, 60) {
				t.Errorf("after an unread stretch %d groups, the first since %v", len(unread), unread[0].Since)
			}
		})
	}
}

func TestReadOf(t *testing.T) {
	s := Snapshot{
		Roles: []rbacv1.Role{{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "r", UID: "1"}}, {ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "r", UID: "2"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "r", UID: "3"}}},
		// a file can give a cluster-wide object a namespace, which means nothing
		ClusterRoles:        []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Namespace: "x", Name: "r", UID: "4"}, Rules: []rbacv1.PolicyRule{pods("get")}}},
		RoleBindings:        []rbacv1.RoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "b", UID: "5"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "u"}}}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "x", Name: "b", UID: "6"}}},
	}
	got := ReadOf(s, minute(1), dated(ByRead, 2))
	want := Read{Began: minute(1), New: dated(ByRead, 2), Objects: []ReadObject{
		{Ref: ObjectRef{Kind: KindClusterRole, Name: "r"}, UID: "4", Part: Part{Rules: []rbacv1.PolicyRule{pods("get")}}},
		{Ref: ObjectRef{Kind: KindClusterRoleBinding, Name: "b"}, UID: "6"},
		{Ref: ObjectRef{Kind: KindRole, Namespace: "a", Name: "r"}, UID: "2"},
		{Ref: ObjectRef{Kind: KindRole, Namespace: "b", Name: "r"}, UID: "3"},
		{Ref: ObjectRef{Kind: KindRoleBinding, Namespace: "a", Name: "b"}, UID: "5", Part: Part{Subjects: []rbacv1.Subject{{Kind: "User", Name: "u"}}}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// One role gains 500 resources of 8 verbs each at one read. They are stored
// as one rule with one date, not as 4,000 atoms.
func TestNewAtomsOfOneReadAreOneGroup(t *testing.T) {
	many := rbacv1.PolicyRule{Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}, APIGroups: []string{"example.com"}}
	for i := range 500 {
		many.Resources = append(many.Resources, fmt.Sprintf("widgets%03d", i))
	}
	h := folded(t, History{}, readAt(0, role(ownAt(-600), pods("get"))), readAt(5, role(ownAt(3), pods("get"), many)))
	o := h.Objects[0]
	if len(o.Dated) != 2 || len(o.Dated[1].Rules) != 1 {
		t.Fatalf("%d groups, want the old rule and one group of one rule", len(o.Dated))
	}
	if n := len(o.Dated[1].atoms(grows)); n != 4000 {
		t.Errorf("the new group has %d atoms, want 4000", n)
	}
	group, err := json.Marshal(o.Dated[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(group) > 8000 {
		t.Errorf("the new group is %d bytes", len(group))
	}
	for _, r := range many.Resources {
		for _, v := range many.Verbs {
			if got := h.Held(grows, ResourceAtom{Verb: v, APIGroup: "example.com", Resource: r}); got != dated(ByRead, 5) {
				t.Fatalf("%s %s is held since %v", v, r, got)
			}
		}
	}
}

// A group written as rules grants its atoms and no other, whatever bytes the
// names hold.
func TestPartOfHoldsItsAtomsAlone(t *testing.T) {
	texts := []string{"", ",", "a", "b", "a,b", "b,b", "*"}
	var all []Atom
	for _, v := range texts {
		for _, x := range texts {
			all = append(all, URLAtom{v, x}, Subject{Kind: KindUser, Name: x}, Subject{Kind: KindServiceAccount, Namespace: "n" + v, Name: x})
			for _, r := range texts {
				all = append(all, ResourceAtom{Verb: v, APIGroup: x, Resource: r})
				for _, n := range texts {
					all = append(all, ResourceAtom{Verb: v, APIGroup: x, Resource: r, Named: true, Name: n})
				}
			}
		}
	}
	rng := rand.New(rand.NewPCG(1, 1))
	for run := range 50 {
		want := map[Atom]bool{}
		dense := rng.Float64()
		for _, a := range all {
			if rng.Float64() < dense {
				want[a] = true
			}
		}
		p := partOf(slices.Collect(maps.Keys(want)))
		got := map[Atom]bool{}
		for _, a := range p.atoms(joined) {
			got[a] = true
		}
		if !maps.Equal(got, want) {
			t.Fatalf("run %d: %d atoms became %d", run, len(want), len(got))
		}
		for range 200 {
			if a := all[rng.IntN(len(all))]; p.grants(joined, a) != want[a] {
				t.Fatalf("run %d: grants %#v is %v, want %v", run, a, !want[a], want[a])
			}
		}
	}
}

// copies is the RBAC of n clusters like a new kind one in one: 154 objects
// and about 2,600 atoms each.
func copies(n int) Snapshot {
	var s Snapshot
	meta := func(field, kind string, c, i int) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: fmt.Sprintf("system:controller:%s-%d-%03d", kind, i, c), UID: types.UID(fmt.Sprintf("%08d-%s-%04d", c, kind, i)),
			CreationTimestamp: metav1.NewTime(minute(-600)), ManagedFields: []metav1.ManagedFieldsEntry{entry(minute(-600), `{"f:`+field+`":{}}`)}}
	}
	for c := range n {
		for i := range 84 {
			var rules []rbacv1.PolicyRule
			for j := range 1 + i%6 {
				rules = append(rules, rbacv1.PolicyRule{Verbs: []string{"get", "list", "watch"}, APIGroups: []string{"example.com"},
					Resources: []string{fmt.Sprintf("widgets%d", j), fmt.Sprintf("widgets%d/status", j), fmt.Sprintf("gadgets%d", j)}})
			}
			m := meta("rules", "role", c, i)
			if i < 72 {
				s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: m, Rules: rules})
			} else {
				m.Namespace = "kube-system"
				s.Roles = append(s.Roles, rbacv1.Role{ObjectMeta: m, Rules: rules})
			}
		}
		for i := range 70 {
			m := meta("subjects", "binding", c, i)
			subjects := []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "kube-system", Name: m.Name}}
			if i < 58 {
				s.ClusterRoleBindings = append(s.ClusterRoleBindings, rbacv1.ClusterRoleBinding{ObjectMeta: m, Subjects: subjects})
			} else {
				m.Namespace = "kube-system"
				s.RoleBindings = append(s.RoleBindings, rbacv1.RoleBinding{ObjectMeta: m, Subjects: subjects})
			}
		}
	}
	return s
}

// The RBAC of 15,400 objects, folded into a history that came from the
// store. docs/plan.md, 7.3, bounds the first two.
func BenchmarkFold(b *testing.B) {
	s := copies(100)
	list := func(m int) Read { return ReadOf(s, minute(m), dated(ByRead, m)) }
	var h History
	raw, err := json.Marshal(Fold(h, list(0), false).Objects)
	if err != nil {
		b.Fatal(err)
	}
	h.From, h.Unbroken, h.CheckedAt = dated(ByRead, 0), dated(ByRead, 0), minute(0)
	if err := json.Unmarshal(raw, &h.Objects); err != nil {
		b.Fatal(err)
	}
	same := list(5)
	s.ClusterRoles[5].Rules = append(slices.Clone(s.ClusterRoles[5].Rules), pods("get"))
	changed := list(5)
	for _, tc := range []struct {
		name    string
		r       Read
		watched bool
	}{{"unchanged", same, true}, {"one changed", changed, true}, {"after an unread stretch", same, false}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Fold(h, tc.r, tc.watched)
			}
		})
	}
	b.Run("reading the times of the objects", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			list(5)
		}
	})
}

// A reader judges by the history with its own read folded in. The history's
// last read was at minute 10 and its collector reads every 5 minutes.
func TestReadBy(t *testing.T) {
	old := ownAt(-600)
	snapshot := func(changed int, verbs ...string) Snapshot {
		m := metav1.ObjectMeta{Namespace: "demo", Name: "grows", UID: "1", ManagedFields: []metav1.ManagedFieldsEntry{entry(minute(changed), `{"f:rules":{}}`)}}
		return Snapshot{Roles: []rbacv1.Role{{ObjectMeta: m, Rules: []rbacv1.PolicyRule{pods(verbs...)}}}}
	}
	stored := folded(t, History{}, readAt(5, role(old, pods("get"))), readAt(10, role(old, pods("get", "list"))))
	stored.Gap = GapFor(5 * time.Minute)
	daily := stored
	daily.Gap = 24 * time.Hour
	own, second, reader := dated(ByOwn, -600), dated(ByRead, 10), Date{By: ByReader}
	for _, tc := range []struct {
		name  string
		h     History
		snap  Snapshot
		began int           // of the read
		age   time.Duration // of the history
		want  map[string]Date
		// broken is set when nobody watched the time before the read.
		broken bool
		gap    time.Duration
	}{
		{"the snapshot of the history's last read", stored, snapshot(-600, "get", "list"), 10, time.Hour,
			map[string]Date{"get": own, "list": second}, false, stored.Gap},
		{"a read right after it", stored, snapshot(-600, "get", "list"), 12, 2 * time.Minute,
			map[string]Date{"get": own, "list": second}, false, stored.Gap},
		{"one that finds more and a new time", stored, snapshot(11, "get", "list", "watch"), 12, 2 * time.Minute,
			map[string]Date{"get": own, "list": second, "watch": reader}, false, stored.Gap},
		{"an older snapshot, which has what is gone and lacks what is new", stored, snapshot(-600, "get", "watch"), 5, time.Minute,
			map[string]Date{"get": own, "watch": reader}, false, stored.Gap},
		{"a collector folded while the reader read", stored, snapshot(-600, "get"), 9, 0,
			map[string]Date{"get": own}, false, stored.Gap},
		{"past the gap, and nothing changed", stored, snapshot(-600, "list", "get"), 40, 30 * time.Minute,
			map[string]Date{"get": own, "list": second}, true, stored.Gap},
		{"past the gap, and its time moved", stored, snapshot(20, "get", "list"), 40, 30 * time.Minute,
			map[string]Date{"get": reader, "list": reader}, true, stored.Gap},
		{"past the gap, and it grew under the same time", stored, snapshot(-600, "get", "list", "watch"), 40, 30 * time.Minute,
			map[string]Date{"get": reader, "list": reader, "watch": reader}, true, stored.Gap},
		{"a stored gap of a day counts as an hour", daily, snapshot(20, "get", "list"), 71, 61 * time.Minute,
			map[string]Date{"get": reader, "list": reader}, true, time.Hour},
		{"and within the hour", daily, snapshot(20, "get", "list"), 70, time.Hour,
			map[string]Date{"get": own, "list": second}, false, time.Hour},
		{"a history dated after the database's time", stored, snapshot(8, "get", "list"), 9, -time.Minute,
			map[string]Date{"get": reader, "list": reader}, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := body(t, tc.h)
			got := tc.h.ReadBy(tc.snap, minute(tc.began), tc.age)
			if body(t, tc.h) != before {
				t.Error("ReadBy changed the history")
			}
			for _, v := range []string{"get", "list", "watch"} {
				want, ok := tc.want[v]
				if !ok {
					want = Date{By: ByNone}
				}
				if since := got.Held(grows, ResourceAtom{Verb: v, Resource: "pods"}); since != want {
					t.Errorf("%s is held since %v, want %v", v, since, want)
				}
			}
			unbroken := tc.h.Unbroken
			if tc.broken {
				unbroken = reader
			}
			if got.From != tc.h.From || got.Unbroken != unbroken || got.Gap != tc.gap {
				t.Errorf("from %v, unbroken %v, gap %v; want %v, %v, %v", got.From, got.Unbroken, got.Gap, tc.h.From, unbroken, tc.gap)
			}
		})
	}
}

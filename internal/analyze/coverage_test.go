package analyze

import (
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// The time a window covers is its span less the stretches the log was not
// read and the stretches nothing was written: the API server was stopped or
// not logging. Neither is time a permission was seen going unused.

func hours(h int) time.Duration { return time.Duration(h) * time.Hour }

func coverageWindow(span int, gaps ...rbac.Gap) rbac.Window {
	w := window()
	w.End = start.Add(hours(span))
	w.Gaps = gaps
	return w
}

func lostGap(from, to int) rbac.Gap {
	return rbac.Gap{From: start.Add(hours(from)), To: start.Add(hours(to)), Msg: "collector was down"}
}

func quietGap(from, to int) rbac.Gap {
	return rbac.Gap{From: start.Add(hours(from)), To: start.Add(hours(to)), Quiet: true, Msg: "nothing was written"}
}

var podReaderSnapshot = rbac.Snapshot{
	ClusterRoles:        []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
	ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "pod-reader", saSubject("app", "x"))},
}

func TestIdleThresholdCountsCoveredTime(t *testing.T) {
	// 110h from first to last record, 64h of them with none: 46h of log.
	w := coverageWindow(110, quietGap(10, 74))
	for _, tc := range []struct {
		name   string
		idle   time.Duration
		want   rbac.Verdict
		reason string
	}{
		{"a 3d threshold over 46h of log", hours(72), rbac.Unobservable, "the audit log covers 46h of a 110h span"},
		{"a threshold equal to the log covered", hours(46), rbac.Unused, ""},
		{"a 1d threshold", hours(24), rbac.Unused, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(podReaderSnapshot, nil, w, Options{Idle: tc.idle})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want || !strings.Contains(f.Reason, tc.reason) {
				t.Errorf("verdict %s (%q), want %s (%q)", f.Verdict, f.Reason, tc.want, tc.reason)
			}
			if tc.want == rbac.Unobservable && !strings.Contains(f.Reason, "less than the 3d idle threshold") {
				t.Errorf("reason %q does not name the threshold", f.Reason)
			}
			if removed := len(res.Removals) > 0; removed != (tc.want == rbac.Unused) {
				t.Errorf("removals %+v with verdict %s", res.Removals, f.Verdict)
			}
		})
	}
}

func TestQuietTimeIsNotUnread(t *testing.T) {
	for _, tc := range []struct {
		name   string
		w      rbac.Window
		want   rbac.Verdict
		reason []string
	}{
		{"20h unread beside 64h quiet, of 110h", coverageWindow(110, lostGap(80, 100), quietGap(10, 74)), rbac.Unused, nil},
		{"20h unread of 30h", coverageWindow(30, lostGap(5, 25)), rbac.Unobservable, []string{"the log was not read for 20h of the 30h window"}},
		{"35h unread beside 64h quiet, of 110h", coverageWindow(110, lostGap(75, 110), quietGap(5, 69)), rbac.Unobservable,
			[]string{"the log was not read for 35h of the 46h", "64h in which nothing was written are not counted"}},
		{"a stretch both unread and quiet counts as unread", coverageWindow(24, lostGap(2, 14), quietGap(1, 20)), rbac.Unobservable,
			[]string{"the log was not read for 12h of the 17h", "7h in which nothing was written"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(podReaderSnapshot, nil, tc.w, Options{})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want {
				t.Errorf("verdict %s (%q), want %s", f.Verdict, f.Reason, tc.want)
			}
			for _, r := range tc.reason {
				if !strings.Contains(f.Reason, r) {
					t.Errorf("reason %q lacks %q", f.Reason, r)
				}
			}
		})
	}
}

// A permission of a subject that made requests before and after a stretch
// the log was not read may have been used inside it. The verdict stays
// Unused, since one restart would otherwise empty the report, but the
// finding says so, also where other permissions of the grant were used.
func TestUnusedAcrossAReadGapIsFlagged(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead),
			clusterRole("cm-reader", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("b", "pod-reader", saSubject("app", "x")), crb("cm", "cm-reader", saSubject("app", "x")),
			crb("devs", "pod-reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
			crb("devs-cm", "cm-reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
			crb("partly", "pod-reader", saSubject("app", "y"))},
	}
	active := func(from, to int) []rbac.Usage {
		x := use(sa("app", "x"), "get", "", "configmaps", "")
		alice := use(rbac.Subject{Kind: rbac.KindUser, Name: "alice"}, "get", "", "configmaps", "", "devs")
		y := use(sa("app", "y"), "get", "", "pods", "")
		for _, u := range []*rbac.Usage{&x, &alice, &y} {
			u.FirstSeen, u.LastSeen = start.Add(hours(from)), start.Add(hours(to))
		}
		return []rbac.Usage{x, alice, y}
	}
	for _, tc := range []struct {
		name  string
		gap   rbac.Gap
		usage []rbac.Usage
		note  bool
	}{
		{"active before and after an unread stretch", lostGap(6, 13), active(2, 20), true},
		{"active only after it", lostGap(6, 13), active(14, 20), false},
		{"active before and after a quiet stretch", quietGap(6, 13), active(2, 20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := window()
			w.Gaps = []rbac.Gap{tc.gap}
			res := Analyze(s, tc.usage, w, Options{})
			for _, binding := range []string{"b", "devs"} {
				f := findings(res, binding)[0]
				if f.Verdict != rbac.Unused {
					t.Errorf("%s: verdict %s (%q), want Unused", binding, f.Verdict, f.Reason)
				}
				if got := strings.Contains(f.Note, "before and after"); got != tc.note {
					t.Errorf("%s: note %q, want one about the unread stretch: %t", binding, f.Note, tc.note)
				}
			}
			for _, binding := range []string{"cm", "devs-cm"} {
				if f := findings(res, binding)[0]; strings.Contains(f.Note, "before and after") {
					t.Errorf("%s: a grant with nothing unused has the note %q", binding, f.Note)
				}
			}
			// get pods was used, list pods was not
			if f := findings(res, "partly")[0]; f.Verdict != rbac.Used || strings.Contains(f.Note, "before and after") != tc.note {
				t.Errorf("partly: verdict %s, note %q, want Used with a note about the unread stretch: %t", f.Verdict, f.Note, tc.note)
			}
		})
	}
}

// "Idle for 3d" means three days of log: the idle window walks back over
// the time the log covered, past a stretch it was not read or held nothing.
func TestIdleWindowWalksBackOverCoveredTime(t *testing.T) {
	const end = 240
	at := func(verb string, last int) rbac.Usage {
		return rbac.Usage{AccessKey: rbac.AccessKey{Verb: verb, Resource: "pods"}, LastSeen: start.Add(hours(last))}
	}
	for _, gap := range []rbac.Gap{quietGap(end-50, end-31), lostGap(end-50, end-31)} {
		w := coverageWindow(end, gap)
		kept, older, got := Recent([]rbac.Usage{at("get", end-80), at("list", end-95)}, w, hours(72))
		if !got.Start.Equal(start.Add(hours(end-91))) || !got.ObservedFrom.Equal(w.Start) || !got.End.Equal(w.End) {
			t.Errorf("quiet %t: idle window %s to %s (observed from %s), want 3d19h before the end", gap.Quiet, got.Start, got.End, got.ObservedFrom)
		}
		if len(kept) != 1 || kept[0].Verb != "get" || len(older) != 1 || older[0].Verb != "list" {
			t.Errorf("quiet %t: kept %+v, older %+v", gap.Quiet, kept, older)
		}
	}
}

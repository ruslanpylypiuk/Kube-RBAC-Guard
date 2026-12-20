package rbac

import (
	"testing"
	"time"
)

// Coverage is the time the log held records: the span less the stretches it
// was not read and the stretches nothing was written. A stretch that is both
// counts as unread, and every stretch counts once.
func TestWindowCoverage(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	lost := func(from, to int) Gap { return Gap{From: at(from), To: at(to), Msg: "lost"} }
	quiet := func(from, to int) Gap { return Gap{From: at(from), To: at(to), Quiet: true, Msg: "quiet"} }
	h := func(n int) time.Duration { return time.Duration(n) * time.Hour }
	for _, tc := range []struct {
		name                   string
		gaps                   []Gap
		covered, unread, quiet time.Duration
	}{
		{"no gap", nil, h(24), 0, 0},
		{"a lost stretch", []Gap{lost(1, 3)}, h(22), h(2), 0},
		{"a quiet stretch", []Gap{quiet(5, 9)}, h(20), 0, h(4)},
		{"lost wins where both", []Gap{lost(1, 5), quiet(3, 9)}, h(16), h(4), h(4)},
		{"overlapping stretches count once", []Gap{quiet(1, 5), quiet(3, 9), lost(10, 12), lost(11, 13)}, h(13), h(3), h(8)},
		{"a gap across the start", []Gap{lost(-2, 2)}, h(22), h(2), 0},
		{"a gap outside the window", []Gap{lost(25, 30), quiet(-5, -1)}, h(24), 0, 0},
		{"an unknown end reaches the window's end", []Gap{{From: at(20), Msg: "position lost"}}, h(20), h(4), 0},
		{"an unknown start reaches the window's start", []Gap{{To: at(2), Msg: "lost"}}, h(22), h(2), 0},
		{"a class gap is not the whole log", []Gap{{From: at(0), To: at(24), Class: "verb:get", Msg: "no get"}}, h(24), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := Window{Start: at(0), End: at(24), Gaps: tc.gaps}
			covered, unread, quiet := w.Coverage()
			if covered != tc.covered || unread != tc.unread || quiet != tc.quiet {
				t.Errorf("coverage = %s covered, %s unread, %s quiet; want %s, %s, %s", covered, unread, quiet, tc.covered, tc.unread, tc.quiet)
			}
		})
	}
	if c, u, q := (Window{}).Coverage(); c != 0 || u != 0 || q != 0 {
		t.Errorf("empty window coverage = %s, %s, %s; want zeros", c, u, q)
	}
}

// CoveredSince walks back from the window's end over covered time only, so
// "idle for 3d" means three days of log, whatever the gaps.
func TestCoveredSinceSkipsGaps(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	w := Window{Start: at(0), End: at(100), Gaps: []Gap{
		{From: at(80), To: at(90), Quiet: true, Msg: "quiet"},
		{From: at(60), To: at(65), Msg: "lost"},
		{From: at(50), To: at(55), Class: "verb:get", Msg: "no get"},
	}}
	for _, tc := range []struct {
		idle time.Duration
		want time.Time
	}{
		{5 * time.Hour, at(95)},
		{10 * time.Hour, at(90)},
		{20 * time.Hour, at(70)},
		{30 * time.Hour, at(55)},
		{85 * time.Hour, at(0)},
		{200 * time.Hour, at(0)},
	} {
		if got := w.CoveredSince(tc.idle); !got.Equal(tc.want) {
			t.Errorf("CoveredSince(%s) = %s, want %s", tc.idle, got, tc.want)
		}
	}
}

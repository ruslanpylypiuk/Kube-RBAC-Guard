package source

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

var cloudT0 = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

var lateness = Lateness{Settle: 5 * time.Minute, Late: time.Hour, Margin: 2 * time.Minute}

// fakeLog is a log service in memory. A record is searchable from Arrived
// plus delay on the provider's clock. Pages hold at most size records, and
// before each page with records come empty pages that carry a token.
type fakeLog struct {
	mu       sync.Mutex
	now      time.Time
	records  []Record
	delay    time.Duration
	size     int
	empty    int
	throttle func(call int) bool
	calls    int
	searches [][2]int64
}

func (f *fakeLog) Search(_ context.Context, start, end int64, token string) (Page, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.throttle != nil && f.throttle(f.calls) {
		return Page{}, &RetryableError{Code: "ThrottlingException", Err: fmt.Errorf("rate exceeded")}
	}
	if token == "" {
		f.searches = append(f.searches, [2]int64{start, end})
	}
	var visible []Record
	for _, r := range f.records {
		if r.Time >= start && r.Time <= end && time.UnixMilli(r.Arrived).Add(f.delay).Compare(f.now) <= 0 {
			visible = append(visible, r)
		}
	}
	slices.SortStableFunc(visible, func(a, b Record) int { return cmp.Or(cmp.Compare(a.Time, b.Time), cmp.Compare(a.ID, b.ID)) })
	// The token is the last key returned plus the empty pages still owed.
	key, owed := "", f.empty
	if token != "" {
		k, n, _ := strings.Cut(token, "|")
		key, owed = k, atoi(n)
	}
	i := 0
	if key != "" {
		i = slices.IndexFunc(visible, func(r Record) bool { return recordKey(r) > key })
		if i < 0 {
			i = len(visible)
		}
	}
	page := Page{Clock: f.now}
	if owed > 0 && i < len(visible) {
		page.Next = key + "|" + strconv.Itoa(owed-1)
		return page, nil
	}
	size := f.size
	if size <= 0 {
		size = 10000
	}
	n := min(size, len(visible)-i)
	page.Records = slices.Clone(visible[i : i+n])
	if i+n < len(visible) {
		page.Next = recordKey(visible[i+n-1]) + "|" + strconv.Itoa(f.empty)
	}
	return page, nil
}

func recordKey(r Record) string { return fmt.Sprintf("%016d/%s", r.Time, r.ID) }

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func (f *fakeLog) set(now time.Time) { f.mu.Lock(); f.now = now; f.mu.Unlock() }

// rec builds a record dated at, arriving late after it, whose message is an
// allowed request of verb by user, identified by id.
func rec(id string, at time.Time, late time.Duration, verb string) Record {
	ev := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":%q,"stage":"ResponseComplete",`+
		`"requestURI":"/api/v1/namespaces/demo/pods","verb":%q,"user":{"username":"system:serviceaccount:demo:app"},`+
		`"objectRef":{"resource":"pods","namespace":"demo","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":200},`+
		`"requestReceivedTimestamp":%q,"stageTimestamp":%q,"annotations":{"authorization.k8s.io/decision":"allow"}}`,
		id, verb, at.UTC().Format(metav1.RFC3339Micro), at.UTC().Format(metav1.RFC3339Micro))
	return Record{ID: id, Time: at.UnixMilli(), Arrived: at.Add(late).UnixMilli(), Message: ev}
}

// commit is what a collector would have stored at one flush point: the
// events emitted so far and the cursor after them.
type commit struct {
	events int
	cursor rbac.Cursor
	at     time.Time
}

type cloudRun struct {
	ids     []string
	commits []commit
	gaps    []rbac.Gap
	settled time.Time
}

func newCloud(f *fakeLog, r *cloudRun, l Lateness) *Cloud {
	return &Cloud{ID: "eks:test", Search: f, Lateness: l, Since: 2 * time.Hour, QuietGap: 10 * time.Minute, ClassQuietGap: 30 * time.Minute,
		RetryBase: time.Millisecond,
		Clock:     func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now },
		Gap:       func(g rbac.Gap) { r.gaps = append(r.gaps, g) },
		Advance: func(c rbac.Cursor, s time.Time) {
			r.commits = append(r.commits, commit{len(r.ids), c, f.now})
			r.settled = s
		}}
}

func (r *cloudRun) emit(f *fakeLog) func(*auditv1.Event, rbac.Cursor) error {
	return func(ev *auditv1.Event, c rbac.Cursor) error {
		id := "malformed"
		if ev != nil {
			id = string(ev.AuditID)
		}
		r.ids = append(r.ids, id)
		r.commits = append(r.commits, commit{len(r.ids), c, f.now})
		return nil
	}
}

// rounds runs one round a minute, each a fresh one-shot run resuming the
// last cursor, from the provider time from to to.
func rounds(t *testing.T, f *fakeLog, r *cloudRun, l Lateness, cursor rbac.Cursor, from, to time.Time) rbac.Cursor {
	t.Helper()
	for now := from; !now.After(to); now = now.Add(time.Minute) {
		f.set(now)
		if err := newCloud(f, r, l).Run(context.Background(), cursor, r.emit(f)); err != nil {
			t.Fatalf("round at %s: %v", now, err)
		}
		if n := len(r.commits); n > 0 {
			cursor = r.commits[n-1].cursor
		}
	}
	return cursor
}

func counts(ids []string) map[string]int {
	out := map[string]int{}
	for _, id := range ids {
		out[id]++
	}
	return out
}

// lateRecords has records at every lateness that decides a pass, some
// sharing a timestamp, and one too late for either pass.
func lateRecords() ([]Record, map[string]int) {
	var rs []Record
	want := map[string]int{}
	add := func(r Record, kept bool) {
		rs = append(rs, r)
		if kept {
			want[r.ID] = 1
		}
	}
	base := cloudT0.Add(10 * time.Minute)
	ms := time.Millisecond
	for i, l := range []time.Duration{0, time.Second, 3*time.Minute - ms, 3 * time.Minute, 3*time.Minute + ms, 10 * time.Minute, 57 * time.Minute, 58 * time.Minute} {
		add(rec(fmt.Sprintf("l%d", i), base.Add(time.Duration(i)*time.Minute), l, "get"), true)
	}
	// Later than late itself: never read. A record later than late minus
	// margin is read only if it was searchable sooner than margin.
	add(rec("toolate", base.Add(20*time.Minute), time.Hour+ms, "get"), false)
	// Five records share one timestamp across page boundaries, owned by both passes.
	for i := range 5 {
		add(rec(fmt.Sprintf("same%d", i), base.Add(30*time.Minute), time.Duration(i)*2*time.Minute, "list"), true)
	}
	// History older than the first start's late bound: every one goes to the
	// head pass, however late it arrived.
	add(rec("old-late", cloudT0.Add(-90*time.Minute), 80*time.Minute, "get"), true)
	return rs, want
}

func TestCloudEmitsEachRecordOnce(t *testing.T) {
	recs, want := lateRecords()
	for _, tc := range []struct {
		name string
		log  *fakeLog
	}{
		{"one page", &fakeLog{}},
		{"pages of two with empty pages between", &fakeLog{size: 2, empty: 2}},
		{"searchable two minutes after arrival", &fakeLog{size: 3, delay: 2 * time.Minute}},
		{"throttled every other call", &fakeLog{size: 2, throttle: func(n int) bool { return n%2 == 0 }}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.log
			f.records = recs
			r := &cloudRun{}
			rounds(t, f, r, lateness, rbac.Cursor{}, cloudT0, cloudT0.Add(2*time.Hour))
			if got := counts(r.ids); !maps.Equal(got, want) {
				t.Fatalf("emitted %v\nwant     %v", got, want)
			}
		})
	}
}

// Lateness past half the bound is logged at each new maximum. One jump of
// two hours also reads the record past the bound: it had arrived before the
// late pass read its range.
func TestCloudLogsLatenessNearTheBound(t *testing.T) {
	recs, _ := lateRecords()
	f := &fakeLog{records: recs}
	r := &cloudRun{}
	var logs []string
	s := newCloud(f, r, lateness)
	s.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	f.set(cloudT0)
	if err := s.Run(context.Background(), rbac.Cursor{}, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	cursor := r.commits[len(r.commits)-1].cursor
	f.set(cloudT0.Add(2 * time.Hour))
	if err := s.Run(context.Background(), cursor, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	var warned []string
	for _, l := range logs {
		if strings.HasPrefix(l, "a record reached the log") {
			warned = append(warned, strings.Fields(l)[5])
		}
	}
	if !slices.Equal(warned, []string{"57m0s", "58m0s", "1h0m0.001s"}) {
		t.Fatalf("lateness warnings %v\nlogs %q", warned, logs)
	}
}

// A crash after any emit or saved position, followed by a restart from that
// cursor, emits exactly the records the uninterrupted run emits after it.
func TestCloudRestartAtEveryCommit(t *testing.T) {
	recs, want := lateRecords()
	f := &fakeLog{records: recs, size: 2, empty: 1}
	ref := &cloudRun{}
	end := cloudT0.Add(2 * time.Hour)
	rounds(t, f, ref, lateness, rbac.Cursor{}, cloudT0, end)
	if !maps.Equal(counts(ref.ids), want) {
		t.Fatalf("uninterrupted run emitted %v", counts(ref.ids))
	}
	for i, c := range ref.commits {
		r := &cloudRun{}
		rounds(t, f, r, lateness, c.cursor, c.at, end)
		got := counts(append(slices.Clone(ref.ids[:c.events]), r.ids...))
		if !maps.Equal(got, want) {
			t.Fatalf("restart at commit %d of %d (%s, %d events): emitted %v", i, len(ref.commits), c.at, c.events, got)
		}
	}
}

// Without --follow one round reads both passes to their bounds. The late
// records of the last hour are read by the next round, once.
func TestCloudOneShotLeavesLateRecordsToTheNextRun(t *testing.T) {
	now := cloudT0.Add(2 * time.Hour)
	f := &fakeLog{now: now, records: []Record{
		rec("prompt", now.Add(-30*time.Minute), time.Second, "get"),
		rec("late", now.Add(-30*time.Minute), 20*time.Minute, "get"),
	}}
	r := &cloudRun{}
	if err := newCloud(f, r, lateness).Run(context.Background(), rbac.Cursor{}, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.ids, []string{"prompt"}) || !r.settled.Equal(now.Add(-time.Hour+time.Millisecond)) {
		t.Fatalf("first run emitted %v, settled %s", r.ids, r.settled)
	}
	rounds(t, f, r, lateness, r.commits[len(r.commits)-1].cursor, now.Add(31*time.Minute), now.Add(31*time.Minute))
	if !slices.Equal(r.ids, []string{"prompt", "late"}) {
		t.Fatalf("after the next run: %v", r.ids)
	}
}

func TestCloudRefusesAChangedLateness(t *testing.T) {
	recs, want := lateRecords()
	f := &fakeLog{records: recs}
	r := &cloudRun{}
	mid := cloudT0.Add(45 * time.Minute)
	cursor := rounds(t, f, r, lateness, rbac.Cursor{}, cloudT0, mid)
	for _, l := range []Lateness{
		{Settle: 10 * time.Minute, Late: time.Hour, Margin: 2 * time.Minute},
		{Settle: 5 * time.Minute, Late: 2 * time.Hour, Margin: 2 * time.Minute},
		{Settle: 5 * time.Minute, Late: time.Hour, Margin: time.Minute},
	} {
		err := newCloud(f, &cloudRun{}, l).Run(context.Background(), cursor, (&cloudRun{}).emit(f))
		if err == nil || !strings.Contains(err.Error(), "--reset-cursor") {
			t.Fatalf("%s: err = %v", l, err)
		}
	}
	// --reset-cursor switches, skipping nothing; records between the
	// settled time and the head position may count twice.
	wider := Lateness{Settle: 10 * time.Minute, Late: time.Hour, Margin: 2 * time.Minute}
	f.set(mid)
	c := newCloud(f, r, wider)
	c.Reset = true
	if err := c.Run(context.Background(), cursor, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	rounds(t, f, r, wider, r.commits[len(r.commits)-1].cursor, mid.Add(time.Minute), cloudT0.Add(3*time.Hour))
	for id := range want {
		if n := counts(r.ids)[id]; n < 1 || n > 2 {
			t.Errorf("%s emitted %d times across the reset", id, n)
		}
	}
}

func TestCloudRefusesClockSkew(t *testing.T) {
	for _, tc := range []struct {
		skew time.Duration
		ok   bool
	}{{0, true}, {29 * time.Second, true}, {-29 * time.Second, true}, {31 * time.Second, false}, {-45 * time.Second, false}} {
		f := &fakeLog{now: cloudT0}
		r := &cloudRun{}
		c := newCloud(f, r, lateness)
		c.Clock = func() time.Time { return cloudT0.Add(tc.skew) }
		err := c.Run(context.Background(), rbac.Cursor{}, r.emit(f))
		if (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "local clock")) {
			t.Errorf("skew %s: err = %v", tc.skew, err)
		}
	}
}

// The provider's clock, not the local one, bounds the passes: with the local
// clock 25s fast a record owned by the head pass is still read.
func TestCloudUsesTheProvidersClock(t *testing.T) {
	now := cloudT0.Add(time.Hour)
	f := &fakeLog{now: now, delay: 2 * time.Minute, records: []Record{rec("edge", now.Add(-5*time.Minute-25*time.Second), 3*time.Minute, "get")}}
	r := &cloudRun{}
	c := newCloud(f, r, lateness)
	c.Clock = func() time.Time { return now.Add(25 * time.Second) }
	if err := c.Run(context.Background(), rbac.Cursor{}, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	searches := f.searches[1:]
	if len(searches) == 0 || searches[0][1] != now.Add(-5*time.Minute).UnixMilli() {
		t.Fatalf("head pass searched %v, want up to %d", searches, now.Add(-5*time.Minute).UnixMilli())
	}
}

func TestCloudStopsOnAFatalError(t *testing.T) {
	f := &fakeLog{now: cloudT0}
	r := &cloudRun{}
	c := newCloud(f, r, lateness)
	c.Search = searchFunc(func(context.Context, int64, int64, string) (Page, error) {
		return Page{}, fmt.Errorf("AccessDeniedException: not authorized to perform logs:FilterLogEvents")
	})
	if err := c.Run(context.Background(), rbac.Cursor{}, r.emit(f)); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("err = %v", err)
	}
}

type searchFunc func(context.Context, int64, int64, string) (Page, error)

func (s searchFunc) Search(ctx context.Context, a, b int64, tok string) (Page, error) {
	return s(ctx, a, b, tok)
}

// The budget spaces requests MinInterval apart.
func TestCloudRequestBudget(t *testing.T) {
	recs, _ := lateRecords()
	f := &fakeLog{now: cloudT0.Add(2 * time.Hour), records: recs, size: 1}
	r := &cloudRun{}
	c := newCloud(f, r, lateness)
	c.Clock = time.Now
	c.MinInterval = 20 * time.Millisecond
	f.now = time.Now()
	f.records = nil
	for _, x := range recs {
		x.Time, x.Arrived = time.Now().Add(-90*time.Minute).UnixMilli(), time.Now().Add(-89*time.Minute).UnixMilli()
		f.records = append(f.records, x)
	}
	began := time.Now()
	if err := c.Run(context.Background(), rbac.Cursor{}, r.emit(f)); err != nil {
		t.Fatal(err)
	}
	if took, least := time.Since(began), time.Duration(f.calls-1)*c.MinInterval; f.calls < 10 || took < least {
		t.Fatalf("%d calls in %s, want at least %s", f.calls, took, least)
	}
}

// heartbeat writes a node lease update every 10 seconds from..to, the
// record EKS logs from every node, and a get every minute.
func heartbeat(from, to time.Time, late time.Duration, skip func(time.Time) bool) []Record {
	var out []Record
	for at := from; at.Before(to); at = at.Add(10 * time.Second) {
		if skip != nil && skip(at) {
			continue
		}
		verb := "update"
		if at.Second() == 0 {
			verb = "get"
		}
		out = append(out, rec(at.Format("150405"), at, late, verb))
	}
	return out
}

func joined(gaps []rbac.Gap) []rbac.Gap {
	return store.MergeWindow(rbac.Window{}, rbac.Window{Gaps: gaps}).Gaps
}

func TestCloudQuietGaps(t *testing.T) {
	from, to := cloudT0, cloudT0.Add(3*time.Hour)
	silent := func(a, b time.Duration) func(time.Time) bool {
		return func(at time.Time) bool { return !at.Before(from.Add(a)) && at.Before(from.Add(b)) }
	}
	at := func(m int) time.Time { return from.Add(time.Duration(m) * time.Minute) }
	for _, tc := range []struct {
		name    string
		records []Record
		want    []rbac.Gap
	}{
		{"a live cluster has no gap", heartbeat(from, to.Add(3*time.Hour), 30*time.Second, nil), nil},
		{"a 9 minute silence is not a gap", heartbeat(from, to.Add(3*time.Hour), 30*time.Second, silent(60*time.Minute, 69*time.Minute)), nil},
		{"a 20 minute silence is one gap", heartbeat(from, to.Add(3*time.Hour), 30*time.Second, silent(60*time.Minute, 80*time.Minute)),
			[]rbac.Gap{{From: at(60), To: at(80), Msg: silenceMsg("")}}},
		// The head pass sees a silence the late pass fills: no gap.
		{"a silence the late pass fills", append(heartbeat(from, to.Add(3*time.Hour), 30*time.Second, silent(60*time.Minute, 80*time.Minute)),
			heartbeat(at(60), at(80), 20*time.Minute, nil)...), nil},
		// gets stop for 50 minutes while leases flow: a get gap, no whole-log gap.
		{"gets silent while the log flows", heartbeat(from, to.Add(3*time.Hour), 30*time.Second, func(t time.Time) bool {
			return t.Second() == 0 && silent(60*time.Minute, 110*time.Minute)(t)
		}), []rbac.Gap{{From: at(60) /* last get at 0:59:00, heard minute ends 1:00 */, To: at(110), Class: "verb:get", Msg: silenceMsg("verb:get")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLog{records: tc.records, size: 50}
			r := &cloudRun{}
			rounds(t, f, r, lateness, rbac.Cursor{}, from.Add(5*time.Minute), to.Add(90*time.Minute))
			// The class silence also ends the get class's first minute early; and
			// classes other than get never had a record, which the window's seen
			// map reports, so only gaps of the whole log and of get count here.
			var got []rbac.Gap
			for _, g := range joined(r.gaps) {
				if g.Class == "" || g.Class == "verb:get" {
					got = append(got, g)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("gaps\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// The ongoing silence of a log that stopped is recorded as the late pass
// passes it, before any record ends it.
func TestCloudRecordsAnOngoingSilence(t *testing.T) {
	from := cloudT0
	f := &fakeLog{records: heartbeat(from, from.Add(time.Hour), 30*time.Second, nil)}
	r := &cloudRun{}
	rounds(t, f, r, lateness, rbac.Cursor{}, from.Add(5*time.Minute), from.Add(3*time.Hour))
	var whole []rbac.Gap
	for _, g := range joined(r.gaps) {
		if g.Class == "" {
			whole = append(whole, g)
		}
	}
	if len(whole) != 1 || !whole[0].From.Equal(from.Add(time.Hour)) || !whole[0].To.Equal(from.Add(2*time.Hour)) {
		t.Fatalf("whole-log gaps %+v, want 1:00 to 2:00 (the late pass's bound at 3:00)", whole)
	}
}

// With --since shorter than --late both passes start at --since: nothing
// older is read, and the history before it is no silence of the log.
func TestCloudSinceShorterThanLate(t *testing.T) {
	now := cloudT0.Add(2 * time.Hour)
	recs := append(heartbeat(now.Add(-time.Hour), now.Add(time.Hour), 30*time.Second, nil),
		rec("before-since", now.Add(-58*time.Minute), 10*time.Minute, "get"),
		rec("after-since", now.Add(-8*time.Minute), 10*time.Minute, "get"))
	f := &fakeLog{records: recs, size: 500}
	r := &cloudRun{}
	cursor := rbac.Cursor{}
	for at := now; !at.After(now.Add(55 * time.Minute)); at = at.Add(5 * time.Minute) {
		f.set(at)
		c := newCloud(f, r, lateness)
		c.Since = 10 * time.Minute
		if err := c.Run(context.Background(), cursor, r.emit(f)); err != nil {
			t.Fatal(err)
		}
		cursor = r.commits[len(r.commits)-1].cursor
	}
	if got := counts(r.ids); got["before-since"] != 0 || got["after-since"] != 1 {
		t.Errorf("before-since emitted %d times, after-since %d, want 0 and 1", got["before-since"], got["after-since"])
	}
	for _, g := range joined(r.gaps) {
		if g.Class == "" {
			t.Errorf("whole-log gap %s to %s on a live log", g.From, g.To)
		}
	}
}

// A catch-up after a stop emits every record once, and the cursor saved
// with each event does not grow with the length of the stop.
func TestCloudCatchUpAfterAStop(t *testing.T) {
	catchUp := func(stop time.Duration) (peak int) {
		t0 := cloudT0.Add(2 * time.Hour)
		f := &fakeLog{now: t0, records: []Record{rec("init", t0.Add(-10*time.Minute), time.Second, "get")}, size: 500}
		r := &cloudRun{}
		if err := newCloud(f, r, lateness).Run(context.Background(), rbac.Cursor{}, r.emit(f)); err != nil {
			t.Fatal(err)
		}
		cursor := r.commits[len(r.commits)-1].cursor
		want := map[string]int{}
		for m := range int(stop / time.Minute) {
			at := t0.Add(time.Duration(m) * time.Minute)
			late := time.Second
			if m%10 == 0 {
				late = 20 * time.Minute
			}
			for i, verb := range []string{"get", "list", "watch"} {
				id := fmt.Sprintf("%s%d", verb, m)
				f.records = append(f.records, rec(id, at.Add(time.Duration(i)*time.Second), late, verb))
				if at.Before(t0.Add(stop - time.Hour)) {
					want[id] = 1
				}
			}
		}
		f.set(t0.Add(stop))
		after := &cloudRun{}
		c := newCloud(f, after, lateness)
		if err := c.Run(context.Background(), cursor, func(ev *auditv1.Event, cur rbac.Cursor) error {
			peak = max(peak, len(cur.Position))
			return after.emit(f)(ev, cur)
		}); err != nil {
			t.Fatal(err)
		}
		got := counts(after.ids)
		for id, n := range want {
			if got[id] != n {
				t.Errorf("after a %s stop %s was emitted %d times", stop, id, got[id])
			}
		}
		for id, n := range got {
			if n != 1 {
				t.Errorf("after a %s stop %s was emitted %d times", stop, id, n)
			}
		}
		for _, g := range joined(after.gaps) {
			if g.Class == "" {
				t.Errorf("after a %s stop: whole-log gap %s to %s on a live log", stop, g.From, g.To)
			}
		}
		return peak
	}
	short, long := catchUp(6*time.Hour), catchUp(24*time.Hour)
	if long > short*5/4 {
		t.Fatalf("the largest cursor is %d bytes after a 24h stop and %d after a 6h one: it grows with the stop", long, short)
	}
}

func TestCloudCursorIsVersioned(t *testing.T) {
	f := &fakeLog{now: cloudT0}
	r := &cloudRun{}
	bad, _ := json.Marshal(map[string]any{"v": 2})
	err := newCloud(f, r, lateness).Run(context.Background(), rbac.Cursor{Position: bad}, r.emit(f))
	if err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestCloudRefusesWhatItCannotTrust(t *testing.T) {
	noClock := searchFunc(func(context.Context, int64, int64, string) (Page, error) { return Page{}, nil })
	for _, tc := range []struct {
		name   string
		set    func(*Cloud)
		cursor []byte
		want   string
	}{
		{name: "negative margin", set: func(c *Cloud) { c.Lateness.Margin = -time.Second }, want: "need 0 <= margin < settle < late"},
		{name: "settle within the margin", set: func(c *Cloud) { c.Lateness.Settle = c.Lateness.Margin }, want: "need 0 <= margin < settle < late"},
		{name: "late before settle", set: func(c *Cloud) { c.Lateness.Late = c.Lateness.Settle }, want: "need 0 <= margin < settle < late"},
		{name: "cut cursor", cursor: []byte(`{"v":`), want: "decode cloud cursor"},
		{name: "no Date header", set: func(c *Cloud) { c.Search = noClock }, want: "without its clock (Date header)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLog{now: cloudT0}
			r := &cloudRun{}
			c := newCloud(f, r, lateness)
			if tc.set != nil {
				tc.set(c)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := c.Run(ctx, rbac.Cursor{Position: tc.cursor}, r.emit(f))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(r.ids) > 0 || len(r.commits) > 0 {
				t.Errorf("emitted %v and committed %d times before refusing", r.ids, len(r.commits))
			}
		})
	}
}

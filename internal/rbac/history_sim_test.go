package rbac

import (
	"container/heap"
	"flag"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
)

// The model behind docs/plan.md, "Measured for phase 7". A cluster of 40
// roles changes about once a minute: a role is created, deleted or created
// again under its name, a permission is added, removed, or removed and added
// back, a label is written. After a day collectors begin to read it every 5
// minutes. One list in 50 fails, one write in 20 reaches the store up to 400
// seconds late, and all collectors stop at once about twice a day. The model
// knows when each permission was really last added.

const (
	simSlots   = 40
	simRefresh = 5 * time.Minute
	day        = 24 * time.Hour
)

var (
	simRuns  = flag.Int("sim.runs", 1, "runs of the fold's model for each number of collectors")
	simEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	simAtoms = func() (out []Atom) {
		for _, v := range []string{"get", "list", "watch", "create", "delete"} {
			for _, r := range []string{"pods", "secrets", "services", "configmaps", "events", "endpoints"} {
				out = append(out, ResourceAtom{Verb: v, Resource: r})
			}
		}
		return out
	}()
)

// simRole is a role of the model. added holds when each of its atoms was last
// added, and applied and labelled are the managedFields times of the two
// managers that write it, zero for none.
type simRole struct {
	uid                        string
	created, applied, labelled time.Time
	cleared                    bool // managedFields were emptied: no write is tracked
	added                      map[Atom]time.Time
	rules                      []rbacv1.PolicyRule
}

func (o *simRole) own() OwnTime {
	return OwnTime{Changed: latest(o.created, latest(o.applied, o.labelled)), Known: !o.applied.IsZero() || !o.labelled.IsZero()}
}

// span is a stretch in which an object granted an atom. gone is zero while it does.
type span struct{ added, gone time.Time }

type simEvent struct {
	at   time.Time
	do   func(now time.Time)
	seen int // orders events of one moment
}

type simQueue []simEvent

func (q simQueue) Len() int { return len(q) }
func (q simQueue) Less(i, j int) bool {
	return q[i].at.Before(q[j].at) || q[i].at.Equal(q[j].at) && q[i].seen < q[j].seen
}
func (q simQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *simQueue) Push(x any)   { *q = append(*q, x.(simEvent)) }
func (q *simQueue) Pop() any {
	last := (*q)[len(*q)-1]
	*q = (*q)[:len(*q)-1]
	return last
}

type simulation struct {
	*rand.Rand
	queue  simQueue
	events int
	roles  [simSlots]*simRole
	uids   int
	spans  map[string]map[Atom][]span // by UID
	// lying makes own times wrong: half the writes of a rule are followed by
	// one that takes the rule's time away, and one change in a hundred
	// empties managedFields.
	lying bool
	down  bool
}

func (w *simulation) in(now time.Time, wait time.Duration, do func(time.Time)) {
	w.events++
	heap.Push(&w.queue, simEvent{now.Add(wait), do, w.events})
}

func (w *simulation) between(a, b time.Duration) time.Duration {
	return a + time.Duration(w.Float64()*float64(b-a))
}

func (w *simulation) about(mean time.Duration) time.Duration {
	return time.Duration(w.ExpFloat64() * float64(mean))
}

func (w *simulation) add(o *simRole, a Atom, now time.Time) {
	o.added[a] = now
	w.spans[o.uid][a] = append(w.spans[o.uid][a], span{added: now})
}

func (w *simulation) remove(o *simRole, a Atom, now time.Time) {
	delete(o.added, a)
	spans := w.spans[o.uid][a]
	spans[len(spans)-1].gone = now
}

// atomsOf are the atoms of o in an order that depends on the seed alone.
func (w *simulation) atomsOf(o *simRole) []Atom {
	var out []Atom
	for _, a := range simAtoms {
		if !o.added[a].IsZero() {
			out = append(out, a)
		}
	}
	w.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// write gives o its rules in some order, as an editor leaves them.
func (w *simulation) write(o *simRole) {
	o.rules = nil
	for _, a := range w.atomsOf(o) {
		o.rules = append(o.rules, partOf([]Atom{a}).Rules...)
	}
}

// apply writes the rules of o as kubectl apply does. A tool that applies the
// same file server-side may follow and take the time away.
func (w *simulation) apply(o *simRole, now time.Time) {
	w.write(o)
	if o.cleared {
		return
	}
	o.applied = now.Truncate(time.Second)
	if w.lying && w.IntN(2) == 0 {
		w.in(now, w.between(5*time.Second, 10*time.Minute), func(time.Time) { o.applied = time.Time{} })
	}
}

func (w *simulation) create(slot int, now time.Time) {
	w.uids++
	o := &simRole{uid: fmt.Sprint(w.uids), created: now.Truncate(time.Second), added: map[Atom]time.Time{}}
	w.spans[o.uid] = map[Atom][]span{}
	if w.IntN(2) == 0 {
		o.labelled = o.created
	} else {
		o.applied = o.created
	}
	for range 3 + w.IntN(4) {
		if a := simAtoms[w.IntN(len(simAtoms))]; o.added[a].IsZero() {
			w.add(o, a, now)
		}
	}
	w.write(o)
	w.roles[slot] = o
}

func (w *simulation) drop(slot int, now time.Time) {
	for _, a := range w.atomsOf(w.roles[slot]) {
		w.remove(w.roles[slot], a, now)
	}
	w.roles[slot] = nil
}

func (w *simulation) change(now time.Time) {
	w.in(now, w.about(time.Minute), w.change)
	slot := w.IntN(simSlots)
	o := w.roles[slot]
	if o == nil {
		w.create(slot, now)
		return
	}
	switch p := w.Float64(); {
	case p < 0.04:
		w.drop(slot, now)
	case p < 0.08:
		w.drop(slot, now)
		w.create(slot, now)
	case p < 0.38:
		if a := simAtoms[w.IntN(len(simAtoms))]; o.added[a].IsZero() {
			w.add(o, a, now)
			w.apply(o, now)
		}
	case p < 0.73:
		atoms := w.atomsOf(o)
		if len(atoms) == 0 {
			return
		}
		w.remove(o, atoms[0], now)
		w.apply(o, now)
		if p < 0.53 {
			return
		}
		wait := w.between(5*time.Second, 2*time.Minute)
		if w.IntN(3) == 0 {
			wait = w.between(2*time.Minute, 6*time.Hour)
		}
		w.in(now, wait, func(now time.Time) {
			if w.roles[slot] == o && o.added[atoms[0]].IsZero() {
				w.add(o, atoms[0], now)
				w.apply(o, now)
			}
		})
	case p < 0.99 || !w.lying: // a label, written server-side, which starts the tracking again
		o.cleared, o.labelled = false, now.Truncate(time.Second)
	default:
		o.cleared, o.applied, o.labelled = true, time.Time{}, time.Time{}
	}
}

func (w *simulation) list(now time.Time) Read {
	r := Read{Began: now}
	for slot, o := range w.roles {
		if o != nil {
			r.Objects = append(r.Objects, ReadObject{Ref: ObjectRef{Kind: KindRole, Namespace: "sim", Name: fmt.Sprintf("r%02d", slot)},
				UID: o.uid, Own: o.own(), Part: Part{Rules: o.rules}})
		}
	}
	return r
}

// dater is one way to date the atoms of the reads that reach the store.
type dater interface {
	// take is false for a read that is dropped.
	take(r Read, collector int) bool
	held(o ReadObject, a Atom) Date
}

// folder is the store's side of Fold: reads in the order they began.
type folder struct {
	h    History
	fold func(History, Read, bool) History
	// moved counts the dates that a fold moved earlier, but not down to its own.
	moved int
}

func (f *folder) take(r Read, _ int) bool {
	if !r.Began.After(f.h.CheckedAt) {
		return false
	}
	next := f.fold(f.h, r, f.h.Watched(r.Began, GapFor(simRefresh)))
	for _, o := range f.h.Objects {
		i, ok := slices.BinarySearchFunc(next.Objects, o.Ref, func(n ObjectHistory, ref ObjectRef) int { return CompareRefs(n.Ref, ref) })
		if !ok || next.Objects[i].UID != o.UID {
			continue
		}
		for _, g := range o.Dated {
			for _, a := range g.atoms(o.Ref) {
				if now := next.Held(o.Ref, a); now.By != ByNone && g.Since.after(now) && (now != r.New || !g.Since.after(r.New)) {
					f.moved++
				}
			}
		}
	}
	f.h = next
	return true
}

func (f *folder) held(o ReadObject, a Atom) Date { return f.h.Held(o.Ref, a) }

// draftFold is the rule the first design had and the review rejected: at the
// end of an unread stretch an object the history lacks, or whose own time is
// later than the last read, is dated by its own time.
func draftFold(h History, r Read, watched bool) History {
	next := Fold(h, r, watched)
	if watched {
		return next
	}
	for i, o := range r.Objects {
		known := slices.ContainsFunc(h.Objects, func(was ObjectHistory) bool { return was.Ref == o.Ref && was.UID == o.UID })
		if o.Own.Known && (!known || o.Own.Changed.After(h.CheckedAt)) {
			next.Objects[i].Dated = whole(Date{At: o.Own.Changed, By: ByOwn}, o.Part)
		}
	}
	return next
}

type simAtomOf struct {
	uid  string
	atom Atom
}

// memories is option C: each collector remembers when it first saw an atom,
// and the store keeps the earliest of what they write.
type memories struct {
	mine  map[int]map[simAtomOf]time.Time
	store map[simAtomOf]time.Time
}

func (m *memories) take(r Read, collector int) bool {
	was, mine, store := m.mine[collector], map[simAtomOf]time.Time{}, map[simAtomOf]time.Time{}
	for _, o := range r.Objects {
		for _, a := range o.Part.atoms(o.Ref) {
			k := simAtomOf{o.UID, a}
			at, ok := was[k]
			if !ok {
				at = r.New.At
			}
			mine[k] = at
			if stored, ok := m.store[k]; ok {
				at = earliest(at, stored)
			}
			store[k] = at
		}
	}
	m.mine[collector], m.store = mine, store
	return true
}

func (m *memories) held(o ReadObject, a Atom) Date {
	return Date{At: m.store[simAtomOf{o.UID, a}], By: ByRead}
}

// tally counts the atoms dated before they were last added, each once, by how
// that came about.
type tally struct {
	folded, dropped int
	between         int // gone and back between two watched reads
	first           int // the own time was already wrong at the first read
	back            int // gone and back in an unread stretch
	added           int // added in an unread stretch
	other           int
}

type trial struct {
	dater
	*tally
	reads   []time.Time // when each read taken began, in order
	counted map[simEarly]bool
}

type simEarly struct {
	simAtomOf
	added time.Time
}

func (v *trial) take(w *simulation, r Read, collector int) {
	if !v.dater.take(r, collector) {
		v.dropped++
		return
	}
	v.folded++
	i, _ := slices.BinarySearchFunc(v.reads, r.Began, time.Time.Compare)
	v.reads = slices.Insert(v.reads, i, r.Began)
	for _, o := range r.Objects {
		for _, a := range o.Part.atoms(o.Ref) {
			v.judge(w.spans[o.UID][a], v.held(o, a), r.Began, simAtomOf{o.UID, a})
		}
	}
}

// at returns the last of spans that began by then.
func at(spans []span, then time.Time) (span, bool) {
	for _, s := range slices.Backward(spans) {
		if !s.added.After(then) {
			return s, true
		}
	}
	return span{}, false
}

func (v *trial) judge(spans []span, d Date, began time.Time, k simAtomOf) {
	now, _ := at(spans, began)
	date := d.At
	if d.By == ByOwn {
		date = date.Add(time.Second) // a whole second, and the write came in it
	}
	id := simEarly{k, now.added}
	if d.At.IsZero() || !date.Before(now.added) || v.counted[id] {
		return
	}
	v.counted[id] = true
	i, _ := slices.BinarySearchFunc(v.reads, now.added, time.Time.Compare) // the first read that could see it
	if i == 0 {
		v.first++
		return
	}
	before := v.reads[i-1]
	was, ok := at(spans, before)
	present := ok && (was.gone.IsZero() || was.gone.After(before))
	unread := i < len(v.reads) && v.reads[i].Sub(before) > GapFor(simRefresh)
	switch {
	case unread && present:
		v.back++
	case unread:
		v.added++
	case present:
		v.between++
	default:
		v.other++
	}
}

func simulate(seed uint64, collectors int, lying bool, days int, trials []*trial) {
	w := &simulation{Rand: rand.New(rand.NewPCG(seed, 7)), lying: lying, spans: map[string]map[Atom][]span{}}
	for slot := range w.roles {
		w.create(slot, simEpoch)
	}
	w.in(simEpoch, w.about(time.Minute), w.change)

	for c := range collectors {
		var read func(now time.Time)
		read = func(now time.Time) {
			next := simRefresh
			if w.IntN(200) == 0 {
				next += w.between(10*time.Second, 90*time.Second) // a restart
			}
			w.in(now, next, read)
			if w.down || w.IntN(50) == 0 {
				return
			}
			late := w.about(3 * time.Second)
			if w.IntN(20) == 0 {
				late = w.between(0, 400*time.Second)
			}
			r := w.list(now)
			w.in(now, late, func(now time.Time) {
				r.New = Date{At: now, By: ByRead}
				for _, v := range trials {
					v.take(w, r, c)
				}
			})
		}
		w.in(simEpoch, day+w.between(0, simRefresh), read)
	}
	var stop func(now time.Time)
	stop = func(now time.Time) {
		w.down = true
		stretch := w.between(20*time.Minute, 2*time.Hour)
		if w.IntN(10) == 0 {
			stretch = w.between(6*time.Hour, 3*day)
		}
		w.in(now, stretch, func(now time.Time) {
			w.down = false
			w.in(now, w.about(day/2), stop)
		})
	}
	w.in(simEpoch, day+w.about(day/2), stop)

	end := simEpoch.Add(time.Duration(days+1) * day)
	for w.queue[0].at.Before(end) {
		e := heap.Pop(&w.queue).(simEvent)
		e.do(e.at)
	}
}

// Fold dates no atom before it was last added, but for the three ways that
// the plan accepts and states. The two designs it rejected fail the same
// count. The plan's numbers are of 40 runs of 14 days: -sim.runs 40.
func TestFoldNeverDatesAnAtomEarly(t *testing.T) {
	for _, tc := range []struct {
		collectors int
		lying      bool
		days       int
	}{{1, false, 4}, {2, false, 2}, {3, false, 2}, {1, true, 5}, {3, true, 2}} {
		t.Run(fmt.Sprintf("%d collectors, own times lie %v", tc.collectors, tc.lying), func(t *testing.T) {
			t.Parallel()
			days := tc.days
			if *simRuns > 1 {
				days = 14
			}
			var fold, draft, optionC tally // of all runs: one run need not meet every way to be early
			for run := range *simRuns {
				f := &folder{fold: Fold}
				trials := []*trial{{dater: f, tally: &fold, counted: map[simEarly]bool{}}}
				if tc.lying {
					trials = append(trials, &trial{dater: &folder{fold: draftFold}, tally: &draft, counted: map[simEarly]bool{}})
				}
				if tc.collectors > 1 {
					trials = append(trials, &trial{dater: &memories{mine: map[int]map[simAtomOf]time.Time{}}, tally: &optionC, counted: map[simEarly]bool{}})
				}
				simulate(uint64(1000*tc.collectors+run), tc.collectors, tc.lying, days, trials)
				if fold.added != 0 || fold.other != 0 || f.moved != 0 {
					t.Fatalf("run %d: %d atoms added in an unread stretch and %d others are dated too early, and %d dates moved earlier", run, fold.added, fold.other, f.moved)
				}
			}
			t.Logf("fold %+v, draft %+v, option C %+v", fold, draft, optionC)

			if !tc.lying && fold.first+fold.back != 0 {
				t.Errorf("%+v: own times that always move were wrong", fold)
			}
			if fold.between == 0 || tc.lying && (fold.first == 0 || fold.back == 0) {
				t.Errorf("%+v: the model did not try every way to be early", fold)
			}
			if tc.lying && draft.added == 0 {
				t.Error("the draft's rule passes, so the model cannot tell it from Fold")
			}
			if tc.collectors > 1 && optionC.other == 0 {
				t.Error("option C passes, so the model cannot tell it from Fold")
			}
		})
	}
}

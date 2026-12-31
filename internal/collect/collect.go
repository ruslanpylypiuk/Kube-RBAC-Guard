// Package collect runs a Source through the normalizer, aggregates accesses
// in memory by AccessKey and periodically flushes them to the store together
// with the source cursor, in one transaction.
package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

type Source interface {
	// Run emits events in order. cursor is the position after ev. Resume starts after from.
	Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error
}

// Adopter is a source that can resume from a cursor saved under another
// source ID, such as the same audit log read through another path.
type Adopter interface {
	// Adopt picks the cursor to resume from among those saved for the
	// cluster under other source IDs; false starts without one.
	Adopt(others []rbac.Cursor) (rbac.Cursor, bool)
}

// Observer is told what the collector does, for metrics. It is called with
// the collector's lock held, RBACRead without, and must not block.
type Observer interface {
	// Event gets counted, denied, skipped, unauthenticated or malformed for
	// every event read.
	Event(result string)
	Flushed(took time.Duration, err error)
	PendingKeys(n int)
	// RBACRead gets a store.ReadResult for every read of the cluster's RBAC.
	RBACRead(result string)
}

type nopObserver struct{}

func (nopObserver) Event(string)                 {}
func (nopObserver) Flushed(time.Duration, error) {}
func (nopObserver) PendingKeys(int)              {}
func (nopObserver) RBACRead(string)              {}

type Config struct {
	Cluster  string
	SourceID string
	// FlushInterval is how often aggregated counts are written. Default 10s.
	FlushInterval time.Duration
	PendingCap    int
	// Snapshot, when set, is read at start and every SnapshotRefresh to learn
	// which resources need object names, and to keep the history of the
	// cluster's RBAC. Without it no new names are recorded and no history is
	// kept.
	Snapshot        func(ctx context.Context) (rbac.Snapshot, error)
	SnapshotRefresh time.Duration
	// Workloads, when set, makes the collector publish: it lists them after
	// each Snapshot and stores both, for readers with no route to the
	// cluster. A failure to list or to store them is logged and does not
	// stop the collector: the stored snapshot grows old, and its readers
	// refuse it.
	Workloads func(ctx context.Context) (rbac.Workloads, error)
	// ClusterUID is the cluster's identity, sent with every window delta so
	// the store refuses to merge another cluster's window under this name.
	// When it is empty, Identity reads it from each snapshot.
	ClusterUID string
	Identity   func(rbac.Snapshot) string
	// AuditPolicy is the text of the policy the API server logs by, stored
	// with the window for whoever reads it, or empty when it is not known.
	AuditPolicy string
	// IdleGap, when set, records a gap at start if the stored window ended
	// longer ago than this. A push source sets it: whatever the sender gave
	// up on while the collector was down is missing.
	IdleGap time.Duration
	// QuietGap, when set, records a silence of the log at least this long,
	// between two records or since the stored window's end, as a quiet gap:
	// a running API server logs lease renewals every few seconds. A silence
	// starts no earlier than the end of the cluster's stored window, which
	// another writer of the cluster may have moved meanwhile. Only a source
	// that reads records in the order they were written sets it.
	QuietGap time.Duration
	Observer Observer
	Logf     func(format string, args ...any)
}

const quietMsg = "no audit record was written: the API server was stopped or was not logging"

// maxBusyFlushes is how many flushes in a row may find the store busy, each
// after the store waited for the lock, before the collector stops.
const maxBusyFlushes = 3

// maxBackdate is how long before the start of the window a record may be
// dated and still move that start. The records of one log are seconds to
// minutes out of order. One dated earlier than that vouches for no time
// between.
const maxBackdate = 10 * time.Minute

// readTimeout bounds one read of the cluster's RBAC, and one of its
// workloads. The source starts only after the first.
const readTimeout = 2 * time.Minute

// While the database takes no births, they are offered again once in
// birthsRetry, and no more than maxBirths of them are kept meanwhile.
const (
	birthsRetry = time.Minute
	maxBirths   = 20_000
)

type Collector struct {
	cfg   Config
	store store.Writer

	mu         sync.Mutex
	normalizer *audit.Normalizer
	usage      map[rbac.AccessKey]*rbac.Usage
	delta      rbac.Window
	cursor     rbac.Cursor
	dirty      bool
	named      map[[2]string]time.Time
	patterns   []rbac.NamedResource
	lastEvent  time.Time
	// opened is the start of the stored window when the run began, or the
	// first record of a run that found none.
	opened     time.Time
	backdated  bool // a record dated before the window was logged
	clusterUID string
	// noHistory is the last error of the history that was logged, and unlisted
	// the kinds of workload that were. Only refreshSnapshot uses them, without
	// the lock.
	noHistory, unlisted string
	// busy counts the flushes in a row that found the store busy.
	busy int
	// births are the ServiceAccounts seen created and not stored yet, each at
	// the latest time.
	births map[rbac.Subject]time.Time
	// noBirths is the last error of a database that takes none, got at
	// birthsTried. It is empty while the database takes them.
	noBirths    string
	birthsTried time.Time
	// failed is the first store error. After it nothing is committed again,
	// so no event emitted before it can be acknowledged by a later flush. It
	// is atomic so that Err, which /healthz calls, never waits for a flush.
	failed atomic.Pointer[error]
	stop   context.CancelFunc
}

func New(cfg Config, st store.Writer) *Collector {
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 10 * time.Second
	}
	if cfg.SnapshotRefresh <= 0 {
		cfg.SnapshotRefresh = 5 * time.Minute
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Observer == nil {
		cfg.Observer = nopObserver{}
	}
	return &Collector{cfg: cfg, store: st, clusterUID: cfg.ClusterUID}
}

// RecordGap notes a stretch of the log the source could not read. A source
// that knows only that something is missing leaves From and To zero: the gap
// then runs from the last event read to now.
func (c *Collector) RecordGap(g rbac.Gap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recordGap(g)
}

func (c *Collector) recordGap(g rbac.Gap) {
	if g.From.IsZero() && g.To.IsZero() {
		g.From, g.To = c.lastEvent, time.Now().UTC()
	}
	class := ""
	if g.Class != "" {
		class = " (" + strings.TrimPrefix(g.Class, "verb:") + ")"
	}
	c.cfg.Logf("gap from %s to %s%s: %s", stamp(g.From), stamp(g.To), class, g.Msg)
	c.delta.Gaps = append(c.delta.Gaps, g)
	c.dirty = true
}

// Advance saves a source position that emitted no event, such as the end of
// records the source read and skipped, with the time before which the source
// has read every record (zero when it reads in order).
func (c *Collector) Advance(cursor rbac.Cursor, settled time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cursor = cursor
	c.delta.Settled = latest(c.delta.Settled, settled.UTC())
	c.dirty = true
}

// CommitBatch is Flush for a webhook delivery whose events were emitted. It
// counts the delivery in the same transaction, and only if that commits: the
// sender retries a batch whose commit failed.
func (c *Collector) CommitBatch(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delta.WebhookBatches.Received++
	c.dirty = true
	err := c.flush(ctx)
	if err != nil {
		c.delta.WebhookBatches.Received--
	}
	return err
}

// RecordRejected counts a webhook delivery refused for what it holds.
func (c *Collector) RecordRejected() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delta.WebhookBatches.Rejected++
	c.dirty = true
}

// RecordThrottled counts a webhook delivery refused because the collector
// was busy.
func (c *Collector) RecordThrottled() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delta.WebhookBatches.Throttled++
	c.dirty = true
}

// Err returns the store error that stopped the collector, if any. It does
// not take the collector's lock.
func (c *Collector) Err() error {
	if err := c.failed.Load(); err != nil {
		return *err
	}
	return nil
}

// Run collects until the source ends or ctx is cancelled, then flushes. A
// failed flush stops the run: the source rereads from the saved cursor, or
// the sender retries every delivery that was not acknowledged.
func (c *Collector) Run(ctx context.Context, src Source) error {
	stored, err := c.store.Window(ctx, c.cfg.Cluster)
	if err != nil {
		return fmt.Errorf("read stored window: %w", err)
	}
	from, err := c.store.Cursor(ctx, c.cfg.Cluster, c.cfg.SourceID)
	if err != nil {
		return fmt.Errorf("read cursor: %w", err)
	}
	if a, ok := src.(Adopter); ok && len(from.Position) == 0 {
		if from, err = c.adopt(ctx, a, from); err != nil {
			return fmt.Errorf("adopt cursor: %w", err)
		}
	}

	c.mu.Lock()
	c.lastEvent, c.opened, c.backdated = stored.End, stored.Start, false
	c.named = map[[2]string]time.Time{}
	for _, n := range stored.NamedResources {
		c.named[[2]string{n.APIGroup, n.Resource}] = n.Since
	}
	c.rebuildPatterns()
	c.normalizer = audit.NewNormalizer(c.cfg.Cluster, c.keepName, from.Pending, c.cfg.PendingCap)
	c.usage = map[rbac.AccessKey]*rbac.Usage{}
	c.births = map[rbac.Subject]time.Time{}
	c.cursor = from
	c.resetDelta()
	c.mu.Unlock()

	if idle := time.Since(stored.End); c.cfg.IdleGap > 0 && !stored.End.IsZero() && idle > c.cfg.IdleGap {
		c.RecordGap(rbac.Gap{From: stored.End, To: time.Now().UTC(), Msg: fmt.Sprintf(
			"no events were received for %s before this start; deliveries the sender gave up on in that time are missing", idle.Round(time.Second))})
	}
	if c.cfg.Snapshot != nil && rbac.GapFor(c.cfg.SnapshotRefresh) <= c.cfg.SnapshotRefresh {
		c.cfg.Logf("the RBAC is read every %s: with an hour or more between two reads, an object that changed is dated as a whole by the later one", c.cfg.SnapshotRefresh)
	}
	c.refreshSnapshot(ctx)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.mu.Lock()
	c.stop = cancel
	c.mu.Unlock()
	// The two tickers have a goroutine each, so a slow read of the RBAC delays
	// no flush.
	var tickers sync.WaitGroup
	tickers.Go(func() {
		// a store error is kept in c.failed and cancels runCtx
		every(runCtx, c.cfg.FlushInterval, func() { c.Flush(runCtx) })
	})
	tickers.Go(func() {
		every(runCtx, c.cfg.SnapshotRefresh, func() { c.refreshSnapshot(runCtx) })
	})

	runErr := src.Run(runCtx, from, func(ev *auditv1.Event, cursor rbac.Cursor) error {
		return c.emit(runCtx, ev, cursor)
	})
	cancel()
	tickers.Wait()
	if err := c.Err(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	final, finalCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer finalCancel()
	err = c.Flush(final)
	for err != nil && c.Err() == nil && final.Err() == nil {
		err = c.Flush(final) // the store was busy; it already waited for the lock
	}
	if err != nil {
		return fmt.Errorf("final flush: %w", err)
	}
	return runErr
}

// every calls f at each interval until ctx ends.
func every(ctx context.Context, interval time.Duration, f func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

// adopt returns the cursor a picks among those saved under other source IDs,
// for this source, which has none, to resume from. The store moves it to this
// source, so only one source keeps the position.
func (c *Collector) adopt(ctx context.Context, a Adopter, from rbac.Cursor) (rbac.Cursor, error) {
	all, err := c.store.Cursors(ctx, c.cfg.Cluster)
	if err != nil {
		return from, err
	}
	others := slices.DeleteFunc(all, func(o rbac.Cursor) bool { return o.Source == c.cfg.SourceID })
	picked, ok := a.Adopt(others)
	if !ok {
		return from, nil
	}
	if err := c.store.MoveCursor(ctx, c.cfg.Cluster, picked.Source, c.cfg.SourceID); err != nil {
		return from, err
	}
	picked.Source = c.cfg.SourceID
	return picked, nil
}

func (c *Collector) emit(ctx context.Context, ev *auditv1.Event, cursor rbac.Cursor) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cursor = cursor
	c.dirty = true
	if ev == nil {
		c.delta.EventsMalformed++
		c.cfg.Observer.Event("malformed")
		return nil
	}
	c.delta.EventsSeen++
	// The window is dated by when records were written: a watch opened
	// before logging began is written inside the log with an older request
	// time. Usage keeps the request time.
	at := ev.StageTimestamp.Time
	if at.IsZero() {
		at = ev.RequestReceivedTimestamp.Time
	}
	if !at.IsZero() {
		at = at.UTC()
		if silent := at.Sub(c.lastEvent); c.cfg.QuietGap > 0 && !c.lastEvent.IsZero() && silent >= c.cfg.QuietGap {
			c.recordQuiet(ctx, at)
		}
		c.widen(at, rbac.ClassOf(ev.Verb))
	}
	if ev.Annotations[audit.TruncatedAnnotation] != "" {
		c.delta.EventsTruncated++
	}
	outcome, accesses := c.normalizer.Normalize(ev)
	switch outcome {
	case audit.Counted:
		c.delta.EventsCounted++
		c.cfg.Observer.Event("counted")
	case audit.Denied:
		c.delta.EventsDenied++
		c.cfg.Observer.Event("denied")
	case audit.Duplicate:
		c.delta.EventsDuplicate++
		c.cfg.Observer.Event("skipped")
	case audit.Ignored:
		c.delta.EventsReceived++
		c.cfg.Observer.Event("skipped")
	case audit.Unauthenticated:
		c.delta.EventsUnauthenticated++
		c.cfg.Observer.Event("unauthenticated")
	default:
		c.delta.EventsUndecided++
		c.cfg.Observer.Event("skipped")
	}
	for _, a := range accesses {
		u, ok := c.usage[a.Key]
		if !ok {
			u = &rbac.Usage{AccessKey: a.Key, FirstSeen: a.Time, LastSeen: a.Time, CommonGroups: slices.Clone(a.Groups)}
			c.usage[a.Key] = u
		}
		u.CommonGroups = slices.DeleteFunc(u.CommonGroups, func(g string) bool { return !slices.Contains(a.Groups, g) })
		u.Count++
		u.FirstSeen = earliest(u.FirstSeen, a.Time)
		u.LastSeen = latest(u.LastSeen, a.Time)
		for _, g := range a.Groups {
			if !slices.Contains(u.Groups, g) {
				u.Groups = append(u.Groups, g)
			}
		}
	}
	if sa, ok := audit.Born(ev); ok && !at.IsZero() {
		was, kept := c.births[sa]
		if kept || c.noBirths == "" || len(c.births) < maxBirths {
			c.births[sa] = latest(was, at)
		}
	}
	c.cfg.Observer.PendingKeys(len(c.usage))
	return nil
}

// widen makes the window hold a record of class written at at. One dated long
// before the window opened does not: its usage counts, but it does not make
// the log cover the time since.
func (c *Collector) widen(at time.Time, class string) {
	if c.opened.IsZero() {
		c.opened = at
	}
	if at.Before(c.opened.Add(-maxBackdate)) {
		if !c.backdated {
			c.backdated = true
			c.cfg.Logf("a record is dated %s, before the window's start at %s: such records add usage and do not move the start", stamp(at), stamp(c.opened))
		}
		return
	}
	c.delta.Start = earliest(c.delta.Start, at)
	c.delta.End = latest(c.delta.End, at)
	c.lastEvent = latest(c.lastEvent, at)
	if class == "" {
		return
	}
	s, ok := c.delta.Seen[class]
	if !ok {
		s.First = at
	}
	c.delta.Seen[class] = rbac.Span{First: earliest(s.First, at), Last: latest(s.Last, at)}
}

// recordQuiet records the silence before a record written at at, which the
// collector's own records put at QuietGap or more. Another writer of the
// cluster may have flushed records since, so the silence runs from the later
// of the last record and the stored window's end. Only that end is taken from
// the store. When the window cannot be read, the silence is recorded as the
// collector saw it.
func (c *Collector) recordQuiet(ctx context.Context, at time.Time) {
	from := c.lastEvent
	if stored, err := c.store.Window(ctx, c.cfg.Cluster); err != nil {
		c.cfg.Logf("read the cluster's window before a quiet gap, recording the silence this collector saw: %v", err)
	} else {
		from = latest(from, stored.End)
	}
	if at.Sub(from) >= c.cfg.QuietGap {
		c.recordGap(rbac.Gap{From: from, To: at, Quiet: true, Msg: quietMsg})
	}
}

// Flush writes the aggregated deltas and the latest cursor in one
// transaction. It returns nil only when everything emitted before the call is
// committed, so a source that acknowledges deliveries may ack after it. A
// store error is permanent for this collector and stops its run; a flush
// interrupted by ctx, or one that found the store busy fewer than
// maxBusyFlushes times in a row, keeps the deltas for the next one.
func (c *Collector) Flush(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flush(ctx)
}

func (c *Collector) flush(ctx context.Context) error {
	if err := c.Err(); err != nil {
		return err
	}
	if !c.dirty {
		return nil
	}
	deltas := make([]rbac.Usage, 0, len(c.usage))
	for _, u := range c.usage {
		d := *u
		d.Groups = slices.Sorted(slices.Values(u.Groups))
		d.CommonGroups = slices.Sorted(slices.Values(u.CommonGroups))
		deltas = append(deltas, d)
	}
	cursor := c.cursor
	cursor.Source = c.cfg.SourceID
	cursor.Pending = c.normalizer.Pending()
	w := c.delta
	w.NamedResources = slices.Clone(c.patterns)
	w.ClusterUID = c.clusterUID
	if c.cfg.AuditPolicy != "" && !w.End.IsZero() {
		w.AuditPolicies = []rbac.AuditPolicy{{First: w.Start, Last: w.End, Policy: c.cfg.AuditPolicy}}
	}
	began := time.Now()
	err := c.recordBirths(ctx)
	if err == nil {
		err = c.store.Flush(ctx, deltas, w, cursor)
	}
	c.cfg.Observer.Flushed(time.Since(began), err)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if temporary(err) && c.busy+1 < maxBusyFlushes {
			c.busy++
			c.cfg.Logf("flush found the store busy (%d of %d tries), keeping the counts for the next: %v", c.busy, maxBusyFlushes, err)
			return err
		}
		c.failed.Store(&err)
		c.cfg.Logf("flush failed, stopping: %v", err)
		if c.stop != nil {
			c.stop()
		}
		return err
	}
	c.busy = 0
	c.usage = map[rbac.AccessKey]*rbac.Usage{}
	c.resetDelta()
	c.dirty = false
	c.cfg.Observer.PendingKeys(0)
	return nil
}

// recordBirths stores the ServiceAccounts seen created. It comes before the
// flush that counts their events: were that lost after it, the events are read
// again. A database that takes no births does not stop the counting.
func (c *Collector) recordBirths(ctx context.Context) error {
	if len(c.births) == 0 || c.noBirths != "" && time.Since(c.birthsTried) < birthsRetry {
		return nil
	}
	births := make([]rbac.Birth, 0, len(c.births))
	for sa, at := range c.births {
		births = append(births, rbac.Birth{Namespace: sa.Namespace, Name: sa.Name, At: at})
	}
	err := c.store.RecordBirths(ctx, c.cfg.Cluster, c.clusterUID, births)
	switch {
	case store.NeedsGrant(err):
		c.birthsTried = time.Now()
		if err.Error() != c.noBirths {
			c.noBirths = err.Error()
			c.cfg.Logf("the creation of ServiceAccounts in cluster %q is not stored, so a grant to a new one can read Unused: %v", c.cfg.Cluster, err)
		}
		return nil
	case err != nil:
		return err
	case c.noBirths != "":
		c.noBirths = ""
		c.cfg.Logf("the creation of ServiceAccounts in cluster %q is stored from here on", c.cfg.Cluster)
	}
	clear(c.births)
	return nil
}

func temporary(err error) bool {
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

func (c *Collector) resetDelta() {
	c.delta = rbac.Window{Cluster: c.cfg.Cluster, Sources: []string{c.cfg.SourceID}, Seen: map[string]rbac.Span{}}
}

func (c *Collector) keepName(apiGroup, resource, subresource string) bool {
	return rbac.KeepName(c.patterns, apiGroup, resource, subresource)
}

// refreshSnapshot reads the current RBAC snapshot, learns from it and hands
// it to the store.
func (c *Collector) refreshSnapshot(ctx context.Context) {
	if c.cfg.Snapshot == nil {
		return
	}
	began := time.Now()
	snap, err := bounded(ctx, c.cfg.Snapshot)
	if err != nil {
		c.cfg.Logf("RBAC snapshot unavailable, object names are recorded only for known patterns: %v", err)
		if ctx.Err() == nil {
			c.cfg.Observer.RBACRead(string(store.ReadFailed))
		}
		return
	}
	c.learn(snap)
	c.observe(ctx, snap, began)
}

// bounded calls read with readTimeout.
func bounded[T any](ctx context.Context, read func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	return read(ctx)
}

// observe folds snap, read from began on, into the cluster's history, and
// stores it with the cluster's workloads when the collector publishes. It
// does not hold the collector's lock, so events are taken in meanwhile.
func (c *Collector) observe(ctx context.Context, snap rbac.Snapshot, began time.Time) {
	r := store.RBACRead{Snapshot: store.Snapshot{Cluster: c.cfg.Cluster, RBAC: snap}, Began: began,
		Gap: rbac.GapFor(c.cfg.SnapshotRefresh), Publish: c.cfg.Workloads != nil}
	if r.Publish {
		workloads, err := bounded(ctx, c.cfg.Workloads)
		if err != nil {
			c.cfg.Logf("workloads unavailable, storing the RBAC snapshot without them: %v", err)
		} else {
			r.Workloads = workloads
			c.logUnlisted(workloads.Unlisted)
		}
	}
	c.mu.Lock()
	r.ClusterUID = c.clusterUID
	c.mu.Unlock()
	done := c.store.Observe(ctx, r)
	if ctx.Err() != nil {
		return
	}
	c.cfg.Observer.RBACRead(string(done.Result))
	c.logHistory(done.History)
	if done.Snapshot != nil {
		c.cfg.Logf("RBAC snapshot not stored, readers of the stored one will refuse it once it is too old: %v", done.Snapshot)
	}
}

// logUnlisted logs which kinds of workload may not be listed once, not at
// every read.
func (c *Collector) logUnlisted(kinds []string) {
	list := strings.Join(kinds, ", ")
	if list != "" && list != c.unlisted {
		c.cfg.Logf("this login may not list %s, so a report of the stored snapshot knows less of the workloads, and says what can read Unused for it: give it list on them, as the chart's ClusterRole does", list)
	}
	c.unlisted = list
}

// logHistory logs why the history is not kept once, not at every read: it can
// take the operator days to give a login its grant.
func (c *Collector) logHistory(err error) {
	switch {
	case err == nil && c.noHistory != "":
		c.noHistory = ""
		c.cfg.Logf("the history of cluster %q is kept from this read on", c.cfg.Cluster)
	case err != nil && err.Error() != c.noHistory:
		c.noHistory = err.Error()
		c.cfg.Logf("the history of cluster %q is not kept: %v", c.cfg.Cluster, err)
	}
}

// learn takes the cluster's identity from snap, unless one was given, and
// adds its name patterns. Patterns are never dropped while collecting, so
// names already being recorded stay recorded. A pattern added after events
// were seen starts at the last event, which keeps its resourceNames rules
// Unobservable for this window.
func (c *Collector) learn(snap rbac.Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.ClusterUID == "" && c.cfg.Identity != nil {
		if uid := c.cfg.Identity(snap); uid != "" && uid != c.clusterUID {
			c.cfg.Logf("cluster %q is UID %s, the UID of ClusterRole cluster-admin", c.cfg.Cluster, uid)
			c.clusterUID = uid
		}
	}
	added := 0
	for _, p := range rbac.NamePatterns(snap) {
		k := [2]string{p.APIGroup, p.Resource}
		if _, ok := c.named[k]; !ok {
			c.named[k] = c.lastEvent
			added++
		}
	}
	if added > 0 {
		c.rebuildPatterns()
		c.dirty = true
		c.cfg.Logf("recording object names for %d new resource patterns", added)
	}
}

func (c *Collector) rebuildPatterns() {
	c.patterns = c.patterns[:0]
	for k, since := range c.named {
		c.patterns = append(c.patterns, rbac.NamedResource{APIGroup: k[0], Resource: k[1], Since: since})
	}
	slices.SortFunc(c.patterns, func(a, b rbac.NamedResource) int {
		return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource))
	})
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "(unknown)"
	}
	return t.Format(time.RFC3339)
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

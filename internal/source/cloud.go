package source

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Record is one audit record as a log service returns it. Times are
// milliseconds since the epoch, as CloudWatch Logs gives them.
type Record struct {
	ID string
	// Time is the record's own timestamp, the only time the service filters
	// and sorts on.
	Time int64
	// Arrived is when the service ingested the record.
	Arrived int64
	Message string
}

// Page is one answer of a search.
type Page struct {
	Records []Record
	// Next continues the search; "" when it is done. A page may be empty
	// and still carry a token.
	Next string
	// Clock is the provider's time when it answered (the HTTP Date header).
	Clock time.Time
}

// LogSearch searches a provider's log by record time, oldest first, with both
// ends included.
type LogSearch interface {
	Search(ctx context.Context, start, end int64, token string) (Page, error)
}

// RetryableError is a failed search that loses nothing when asked again
// later: throttling, a server error, a dropped connection.
type RetryableError struct {
	Code string
	Err  error
}

func (e *RetryableError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *RetryableError) Unwrap() error { return e.Err }

// Lateness sets how the two passes split the records. It is saved in the
// cursor at the first start and never changed by a later one: which pass
// owns a record depends on it, so a change could skip records or read them
// twice. --reset-cursor switches to new values.
type Lateness struct {
	// Settle is how far behind the provider's clock the head pass reads.
	Settle time.Duration `json:"settle"`
	// Late is how far behind the late pass reads. A record that reaches the
	// log more than Late-Margin after its time is never read.
	Late time.Duration `json:"late"`
	// Margin bounds how long a record takes to become searchable after it
	// arrived.
	Margin time.Duration `json:"margin"`
}

func (l Lateness) String() string {
	return fmt.Sprintf("--settle %s --late %s --margin %s", l.Settle, l.Late, l.Margin)
}

// Cloud reads an audit log that a provider ships to its log service, where a
// record can arrive minutes after records dated later. Two passes read the
// same time order. The head pass trails the provider's clock by Settle and
// emits records that arrived at most Settle-Margin after their time; the late
// pass trails by Late and emits the rest. Ownership depends only on the
// record, so each record is emitted once, and a restart resumes each pass
// at its saved position.
type Cloud struct {
	ID       string
	Search   LogSearch
	Lateness Lateness
	// Since is how much history the first start reads.
	Since time.Duration
	// QuietGap is the shortest silence of the whole log recorded as a gap;
	// ClassQuietGap the same for one class of request (rbac.Classes) while
	// other requests arrive. 0 turns either off.
	QuietGap, ClassQuietGap time.Duration
	// Follow keeps reading. Without it one round reads both passes up to
	// their bounds and returns; the late pass's last Late is read next time.
	Follow bool
	// Reset replaces a saved cursor's lateness with Lateness. Both passes
	// restart at the older of the saved positions, so up to Late of records
	// may be counted twice, and none is skipped.
	Reset bool
	Poll  time.Duration
	// MaxSkew is how far the local clock may be from the provider's.
	MaxSkew time.Duration
	// MinInterval spaces requests, which share a per-account quota.
	MinInterval time.Duration
	// RetryBase is the first backoff after a retryable error; it doubles up
	// to a minute.
	RetryBase time.Duration
	// Clock is the local clock, for tests.
	Clock func() time.Time
	// Gap records a silence; Advance saves a position that emitted no event,
	// with the time before which every record was read.
	Gap      func(rbac.Gap)
	Advance  func(rbac.Cursor, time.Time)
	Requests func(code string)
	Lag      func(time.Duration)
	Logf     func(format string, args ...any)

	server   time.Time // the provider's clock at the last answer
	local    time.Time // the local clock then
	lastCall time.Time
	failures int
	latest   time.Duration // the largest lateness logged
}

const cloudCursorVersion = 1

// cloudCursor is the cloud source's cursor payload.
type cloudCursor struct {
	V        int      `json:"v"`
	Lateness Lateness `json:"lateness"`
	// LateFrom is the first start minus Late, or where the first start
	// began reading if that is later. Every older record had arrived before
	// then, so the head pass owns them all.
	LateFrom int64    `json:"lateFrom"`
	Head     position `json:"head"`
	Late     position `json:"late"`
	Quiet    quiet    `json:"quiet"`
}

// position: every record dated before T was read, and those dated T with
// these IDs.
type position struct {
	T   int64    `json:"t"`
	IDs []string `json:"ids,omitempty"`
}

func (p *position) add(r Record) {
	switch {
	case r.Time > p.T:
		p.T, p.IDs = r.Time, []string{r.ID}
	case r.Time == p.T:
		p.IDs = append(p.IDs, r.ID)
	}
}

const minute = int64(time.Minute / time.Millisecond)

// quiet finds silences in what both passes emitted, once both have read
// past them. Heard holds, per class ("" for any record), the minutes heard
// that are not scanned yet; Next is the first minute not scanned, 0 before
// the first record.
type quiet struct {
	Next  int64              `json:"next"`
	Heard map[string][]int64 `json:"heard,omitempty"`
	State map[string]*hush   `json:"state,omitempty"`
}

// hush is one class's silence so far: since the end of the last minute it
// was heard, over Live minutes in which the log had other records. Open
// means it was long enough and is recorded up to Since.
type hush struct {
	Since int64 `json:"since"`
	Live  int64 `json:"live"`
	Open  bool  `json:"open,omitempty"`
}

var quietMsg = map[string]string{"": "no audit records were found: logging was off, delivery stalled, or the records are past the log group's retention"}

func silenceMsg(class string) string {
	if m, ok := quietMsg[class]; ok {
		return m
	}
	return "no " + strings.TrimPrefix(class, "verb:") + " requests were found while other requests were"
}

func (q *quiet) hear(t int64, class string) {
	m := t / minute
	if m < q.Next {
		return
	}
	if q.Heard == nil {
		q.Heard = map[string][]int64{}
	}
	for _, c := range []string{"", class} {
		if i, found := slices.BinarySearch(q.Heard[c], m); !found {
			q.Heard[c] = slices.Insert(q.Heard[c], i, m)
		}
		if class == "" {
			break
		}
	}
}

// scan walks the minutes before settled and returns the silences in them.
// A whole-log silence of at least its threshold plus a minute is always
// found, one shorter than the threshold never. A class's silence counts
// only minutes in which the log had records, so an outage of the whole log
// is one gap, not one per class.
func (q *quiet) scan(settled int64, thresholds map[string]time.Duration) []rbac.Gap {
	end := settled / minute
	if q.Next == 0 {
		if len(q.Heard[""]) == 0 || q.Heard[""][0] >= end {
			return nil
		}
		q.Next = q.Heard[""][0]
		q.State = map[string]*hush{}
		for c := range thresholds {
			q.State[c] = &hush{Since: q.Next * minute}
		}
	}
	long := func(c string, h *hush) bool {
		th := thresholds[c]
		return th > 0 && (h.Open || time.Duration(h.Live)*time.Minute >= th)
	}
	gap := func(c string, from, to int64) rbac.Gap {
		return rbac.Gap{From: time.UnixMilli(from).UTC(), To: time.UnixMilli(to).UTC(), Class: c, Msg: silenceMsg(c)}
	}
	var out []rbac.Gap
	for m := q.Next; m < end; m++ {
		live := has(q.Heard[""], m)
		for c, h := range q.State {
			if c != "" && !live {
				continue
			}
			if !has(q.Heard[c], m) {
				h.Live++
				continue
			}
			if long(c, h) {
				out = append(out, gap(c, h.Since, m*minute))
			}
			*h = hush{Since: (m + 1) * minute}
		}
	}
	for c, h := range q.State {
		if long(c, h) && end*minute > h.Since {
			out = append(out, gap(c, h.Since, end*minute))
			*h = hush{Since: end * minute, Open: true}
		}
	}
	if end > q.Next {
		q.Next = end
	}
	for c, ms := range q.Heard {
		i, _ := slices.BinarySearch(ms, q.Next)
		q.Heard[c] = slices.Clip(ms[i:])
	}
	slices.SortFunc(out, func(a, b rbac.Gap) int { return cmp.Or(a.From.Compare(b.From), cmp.Compare(a.Class, b.Class)) })
	return out
}

func has(ms []int64, m int64) bool { _, found := slices.BinarySearch(ms, m); return found }

type pass uint8

const (
	headPass pass = iota
	latePass
)

func (c *cloudCursor) owner(r Record) pass {
	if r.Time < c.LateFrom || time.Duration(r.Arrived-r.Time)*time.Millisecond <= c.Lateness.Settle-c.Lateness.Margin {
		return headPass
	}
	return latePass
}

// settled is the time before which both passes have read every record.
func (c *cloudCursor) settled() int64 { return min(c.Head.T, c.Late.T) }

func (s *Cloud) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Cloud) defaults() error {
	l := s.Lateness
	if l.Margin < 0 || l.Settle <= l.Margin || l.Late <= l.Settle {
		return fmt.Errorf("cloud: need 0 <= margin < settle < late, got %s", l)
	}
	if s.Poll <= 0 {
		s.Poll = 30 * time.Second
	}
	if s.MaxSkew <= 0 {
		s.MaxSkew = 30 * time.Second
	}
	if s.RetryBase <= 0 {
		s.RetryBase = time.Second
	}
	if s.Clock == nil {
		s.Clock = time.Now
	}
	return nil
}

// now is the provider's clock: its last answer plus the local time since.
func (s *Cloud) now() time.Time { return s.server.Add(s.Clock().Sub(s.local)) }

// Run reads until ctx is cancelled, or for one round without Follow. A
// denied call, a missing log group or a clock off by more than MaxSkew stops
// it with the error; throttling and server errors are retried and move no
// position.
func (s *Cloud) Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error {
	if err := s.defaults(); err != nil {
		return err
	}
	// The first search learns the provider's clock and checks access.
	for t := s.Clock().UnixMilli(); ; {
		_, err := s.search(ctx, t, t, "")
		var retry *RetryableError
		if !errors.As(err, &retry) {
			if err != nil {
				return stopped(err)
			}
			break
		}
		if err := s.backoff(ctx, retry); err != nil {
			return stopped(err)
		}
	}
	cur, err := s.resume(from)
	if err != nil {
		return err
	}
	for {
		now := s.now().UnixMilli()
		head := now - s.Lateness.Settle.Milliseconds()
		// After a stop the head pass reads a slice of Late at a time and the
		// late pass follows it, so silences are scanned as they are passed and
		// the cursor, saved with every event, stays as small as when following.
		for {
			upper := min(head, max(cur.Head.T, cur.Late.T)+cur.Lateness.Late.Milliseconds())
			if err := s.read(ctx, cur, headPass, upper, emit); err != nil {
				return stopped(err)
			}
			if err := s.read(ctx, cur, latePass, min(now-cur.Lateness.Late.Milliseconds(), cur.Head.T-1), emit); err != nil {
				return stopped(err)
			}
			if upper == head {
				break
			}
		}
		if s.Lag != nil {
			s.Lag(s.now().Sub(time.UnixMilli(cur.Head.T)))
		}
		if !s.Follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.Poll):
		}
	}
}

func stopped(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

func (s *Cloud) resume(from rbac.Cursor) (*cloudCursor, error) {
	now := s.now().UnixMilli()
	if len(from.Position) == 0 {
		start := now - max(s.Since, s.Lateness.Settle).Milliseconds()
		lateFrom := max(now-s.Lateness.Late.Milliseconds(), start)
		s.logf("no saved cursor: reading from %s, late records from %s", stampMs(start), stampMs(lateFrom))
		return &cloudCursor{V: cloudCursorVersion, Lateness: s.Lateness, LateFrom: lateFrom, Head: position{T: start}, Late: position{T: lateFrom}}, nil
	}
	var c cloudCursor
	if err := json.Unmarshal(from.Position, &c); err != nil {
		return nil, fmt.Errorf("decode cloud cursor: %w", err)
	}
	if c.V != cloudCursorVersion {
		return nil, fmt.Errorf("the saved cursor has version %d, which this build cannot read; collect into a new database", c.V)
	}
	if s.Reset {
		restart := c.settled()
		s.logf("--reset-cursor: %s replaces %s; both passes restart at %s, so requests up to %s may be counted twice",
			s.Lateness, c.Lateness, stampMs(restart), stampMs(c.Head.T))
		c.Lateness, c.LateFrom = s.Lateness, restart
		c.Head, c.Late = position{T: restart}, position{T: restart}
		return &c, nil
	}
	if c.Lateness != s.Lateness {
		return nil, fmt.Errorf("the saved cursor was written with %s and this run asks for %s: a change could skip records, "+
			"so run with the saved values, or pass --reset-cursor to switch (requests of the last %s may then be counted twice)",
			c.Lateness, s.Lateness, c.Lateness.Late)
	}
	s.logf("resuming: head pass at %s, late pass at %s", stampMs(c.Head.T), stampMs(c.Late.T))
	return &c, nil
}

// read runs one pass from its position to upper, to the last page. A
// retryable error asks for the same page again after a backoff: a token
// stays valid for a day, and a restart from the position could fetch the
// same page of records sharing one timestamp again and again.
func (s *Cloud) read(ctx context.Context, cur *cloudCursor, which pass, upper int64, emit func(*auditv1.Event, rbac.Cursor) error) error {
	pos := &cur.Head
	if which == latePass {
		pos = &cur.Late
	}
	if upper < pos.T {
		return nil
	}
	start := position{T: pos.T, IDs: slices.Clone(pos.IDs)}
	token := ""
	for {
		page, err := s.search(ctx, start.T, upper, token)
		var retry *RetryableError
		if errors.As(err, &retry) {
			if err := s.backoff(ctx, retry); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		for _, r := range page.Records {
			if r.Time == start.T && slices.Contains(start.IDs, r.ID) {
				continue
			}
			pos.add(r)
			if cur.owner(r) != which {
				continue
			}
			if err := s.emit(cur, r, emit); err != nil {
				return err
			}
		}
		if page.Next == "" {
			if upper+1 > pos.T {
				*pos = position{T: upper + 1}
			}
			s.settle(cur)
			return nil
		}
		token = page.Next
		s.settle(cur)
	}
}

func (s *Cloud) emit(cur *cloudCursor, r Record, emit func(*auditv1.Event, rbac.Cursor) error) error {
	ev, how := audit.Decode([]byte(r.Message), time.UnixMilli(r.Time).UTC())
	class := ""
	if how != audit.Malformed {
		class = rbac.ClassOf(ev.Verb)
	}
	cur.Quiet.hear(r.Time, class)
	// A record past half the bound warns that later ones may exceed it; it
	// is no gap, since this one was read. History before LateFrom is read
	// whatever its lateness.
	bound := cur.Lateness.Late - cur.Lateness.Margin
	if late := time.Duration(r.Arrived-r.Time) * time.Millisecond; r.Time >= cur.LateFrom && late > bound/2 && late > s.latest {
		s.latest = late
		s.logf("a record reached the log %s after its time; records later than %s (--late minus --margin) may be missed", late, bound)
	}
	return emit(ev, s.cursor(cur))
}

// settle records the silences both passes have read past and saves the
// position.
func (s *Cloud) settle(cur *cloudCursor) {
	settled := cur.settled()
	gaps := cur.Quiet.scan(settled, map[string]time.Duration{"": s.QuietGap, "verb:get": s.ClassQuietGap, "verb:list": s.ClassQuietGap, "verb:watch": s.ClassQuietGap})
	if s.Gap != nil {
		for _, g := range gaps {
			s.Gap(g)
		}
	}
	if s.Advance != nil {
		s.Advance(s.cursor(cur), time.UnixMilli(settled).UTC())
	}
}

func (s *Cloud) cursor(cur *cloudCursor) rbac.Cursor {
	b, _ := json.Marshal(cur)
	return rbac.Cursor{Source: s.ID, Position: b}
}

// search spends one request of the budget and learns the provider's clock.
func (s *Cloud) search(ctx context.Context, start, end int64, token string) (Page, error) {
	if wait := s.lastCall.Add(s.MinInterval).Sub(s.Clock()); wait > 0 {
		select {
		case <-ctx.Done():
			return Page{}, ctx.Err()
		case <-time.After(wait):
		}
	}
	s.lastCall = s.Clock()
	page, err := s.Search.Search(ctx, start, end, token)
	if s.Requests != nil {
		code := "ok"
		var retry *RetryableError
		switch {
		case errors.As(err, &retry):
			code = retry.Code
		case err != nil:
			code = "error"
		}
		s.Requests(code)
	}
	if err != nil {
		return page, err
	}
	s.failures = 0
	if page.Clock.IsZero() {
		return page, errors.New("cloud: the log service answered without its clock (Date header)")
	}
	local := s.Clock()
	if skew := local.Sub(page.Clock); skew > s.MaxSkew || -skew > s.MaxSkew {
		return page, fmt.Errorf("cloud: the local clock is %s off the log service's (%s); fix the clock, at most %s is allowed",
			skew.Round(time.Second), page.Clock.UTC().Format(time.RFC3339), s.MaxSkew)
	}
	s.server, s.local = page.Clock, local
	return page, nil
}

func (s *Cloud) backoff(ctx context.Context, err *RetryableError) error {
	d := min(s.RetryBase<<min(s.failures, 10), time.Minute)
	s.failures++
	s.logf("search failed (%v), retrying in %s", err, d)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func stampMs(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

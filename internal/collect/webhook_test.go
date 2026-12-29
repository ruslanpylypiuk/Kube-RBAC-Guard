package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// eventList wraps audit log lines in the EventList the API server POSTs.
func eventList(lines []string) []byte {
	items := make([]string, len(lines))
	for i, l := range lines {
		items[i] = strings.TrimSpace(l)
	}
	return []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[` + strings.Join(items, ",") + `]}`)
}

func batches(lines []string, size int) [][]byte {
	var out [][]byte
	for i := 0; i < len(lines); i += size {
		out = append(out, eventList(lines[i:min(i+size, len(lines))]))
	}
	return out
}

type webhookRun struct {
	url  string
	stop context.CancelFunc
	done chan error
}

func startWebhook(t *testing.T, st store.Writer, opts ...func(*source.Webhook)) *webhookRun {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &source.Webhook{Listener: ln}
	for _, o := range opts {
		o(w)
	}
	c := New(Config{Cluster: "kind", SourceID: w.ID(), FlushInterval: time.Hour}, st)
	w.Commit, w.Rejected, w.Throttled = c.CommitBatch, c.RecordRejected, c.RecordThrottled
	ctx, cancel := context.WithCancel(context.Background())
	r := &webhookRun{url: "http://" + ln.Addr().String() + "/", stop: cancel, done: make(chan error, 1)}
	go func() { r.done <- c.Run(ctx, w) }()
	return r
}

func (r *webhookRun) post(t *testing.T, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (r *webhookRun) finish(t *testing.T) {
	t.Helper()
	r.stop()
	if err := <-r.done; err != nil {
		t.Fatal(err)
	}
}

func withoutBatches(w rbac.Window) rbac.Window {
	w.WebhookBatches = rbac.WebhookBatches{}
	return w
}

// Every 200 is sent after its batch is in the store, and the stored result
// equals reading the same events from a file.
func TestWebhookAcksAfterCommitAndMatchesFileSource(t *testing.T) {
	lines := stream(40)
	wantU, wantW := uninterrupted(t, lines)
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st)
	sent := 0
	for _, b := range batches(lines, 7) {
		if code := run.post(t, b); code != http.StatusOK {
			t.Fatalf("POST = %d", code)
		}
		sent++
		_, w := result(t, st)
		if w.WebhookBatches.Received != int64(sent) {
			t.Fatalf("batch %d acknowledged before it was committed: window %+v", sent, w)
		}
	}
	run.finish(t)
	gotU, gotW := result(t, st)
	compare(t, gotU, withoutBatches(gotW), wantU, wantW)
	if gotW.WebhookBatches != (rbac.WebhookBatches{Received: int64(sent)}) {
		t.Fatalf("batches = %+v", gotW.WebhookBatches)
	}
}

// A flush that fails answers non-2xx and commits nothing. The sender's retry
// after a restart counts the batch once, and a later redelivery adds nothing.
func TestWebhookFailedFlushIsRetriedAndCountedOnce(t *testing.T) {
	lines := stream(40)
	first, second := lines[:20], lines[20:]
	wantU, wantW := uninterrupted(t, lines)
	st := &crashingStore{dbStore: openStore(t, t.TempDir())}

	run := startWebhook(t, st)
	if code := run.post(t, eventList(first)); code != http.StatusOK {
		t.Fatalf("first batch = %d", code)
	}
	st.crashed = true
	if code := run.post(t, eventList(second)); code/100 == 2 {
		t.Fatalf("batch answered %d although its flush failed", code)
	}
	if err := <-run.done; !errors.Is(err, errCrash) {
		t.Fatalf("collector after a failed flush returned %v", err)
	}
	firstU, firstW := uninterrupted(t, first)
	gotU, gotW := result(t, st.dbStore)
	compare(t, gotU, withoutBatches(gotW), firstU, firstW)
	if t.Failed() {
		t.Fatal("the failed batch left counts behind")
	}

	st.crashed = false
	run = startWebhook(t, st)
	if code := run.post(t, eventList(second)); code != http.StatusOK {
		t.Fatalf("retried batch = %d", code)
	}
	if code := run.post(t, eventList(second)); code != http.StatusOK {
		t.Fatalf("redelivered batch = %d", code)
	}
	run.finish(t)
	gotU, gotW = result(t, st.dbStore)
	compare(t, gotU, withoutBatches(gotW), wantU, wantW)
}

// Concurrent duplicate deliveries of each batch count once.
func TestWebhookRedeliveriesCountOnce(t *testing.T) {
	lines := stream(40)
	wantU, wantW := uninterrupted(t, lines)
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st)
	bs := batches(lines, 5)
	for _, b := range bs {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if code := run.post(t, b); code != http.StatusOK {
					t.Errorf("POST = %d", code)
				}
			})
		}
		wg.Wait()
	}
	run.finish(t)
	gotU, gotW := result(t, st)
	compare(t, gotU, withoutBatches(gotW), wantU, wantW)
	if gotW.WebhookBatches.Received != int64(4*len(bs)) {
		t.Fatalf("received %d batches, want %d", gotW.WebhookBatches.Received, 4*len(bs))
	}
}

// Batches can arrive out of order, because the API server sends them
// concurrently. A request whose ResponseComplete arrives before its
// ResponseStarted is counted twice: counts may grow, never shrink.
func TestWebhookReorderedBatchesNeverUndercount(t *testing.T) {
	lines := stream(40)
	wantU, wantW := uninterrupted(t, lines)
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st)
	bs := batches(lines, 3)
	for i := len(bs) - 1; i >= 0; i-- {
		if code := run.post(t, bs[i]); code != http.StatusOK {
			t.Fatalf("POST = %d", code)
		}
	}
	run.finish(t)
	gotU, gotW := result(t, st)
	got := map[rbac.AccessKey]int64{}
	for _, u := range gotU {
		got[u.AccessKey] = u.Count
	}
	for _, u := range wantU {
		if got[u.AccessKey] < u.Count {
			t.Errorf("%+v counted %d, in order %d", u.AccessKey, got[u.AccessKey], u.Count)
		}
	}
	if gotW.EventsSeen != wantW.EventsSeen || gotW.EventsCounted < wantW.EventsCounted {
		t.Fatalf("window %+v, in order %+v", gotW, wantW)
	}
}

// Rejected batches are recorded in the window and count no events.
func TestWebhookRejectedBatchesAreRecorded(t *testing.T) {
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st)
	if code := run.post(t, []byte(`{"kind":"EventList"`)); code != http.StatusBadRequest {
		t.Fatalf("malformed = %d", code)
	}
	valid := stream(4)
	if code := run.post(t, eventList(valid)); code != http.StatusOK {
		t.Fatalf("valid = %d", code)
	}
	run.finish(t)
	_, w := result(t, st)
	if w.WebhookBatches != (rbac.WebhookBatches{Received: 1, Rejected: 1}) || w.EventsSeen != int64(len(valid)) {
		t.Fatalf("window = %+v", w)
	}
}

// A delivery refused with 429 while a slow sender holds the only slot is
// recorded, so the report can warn that a batch refused every time is lost.
func TestWebhookThrottledDeliveriesAreRecorded(t *testing.T) {
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st, func(w *source.Webhook) { w.MaxConcurrent, w.BusyWait = 1, 20*time.Millisecond })
	body := eventList(stream(2))
	slow, err := net.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(run.url, "http://"), "/"))
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	fmt.Fprintf(slow, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body[:10])
	code := 0
	for deadline := time.Now().Add(5 * time.Second); code != http.StatusTooManyRequests && time.Now().Before(deadline); {
		code = run.post(t, body) // until the slow sender holds the slot
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("a delivery while the only slot is held = %d", code)
	}
	if _, err := slow.Write(body[10:]); err != nil {
		t.Fatal(err)
	}
	if reply, err := io.ReadAll(slow); err != nil || !strings.HasPrefix(string(reply), "HTTP/1.1 200") {
		t.Fatalf("the slow delivery: %.40q, %v", reply, err)
	}
	run.finish(t)
	_, w := result(t, st)
	if w.WebhookBatches.Throttled < 1 || w.WebhookBatches.Received < 1 || w.EventsSeen != 2 {
		t.Fatalf("window %+v, want a throttled delivery and the slow batch's 2 events", w.WebhookBatches)
	}
}

// The API server retries every error, 400 and 413 included, up to five
// times. Retries of one rejected batch record one rejection.
func TestWebhookRetriedRejectionCountsOnce(t *testing.T) {
	st := openStore(t, t.TempDir())
	run := startWebhook(t, st, func(w *source.Webhook) { w.MaxBodyBytes = 2048 })
	malformed := []byte(`{"kind":"EventList"`)
	tooBig := eventList(stream(8))
	for range 5 {
		if code := run.post(t, malformed); code != http.StatusBadRequest {
			t.Fatalf("malformed = %d", code)
		}
		if code := run.post(t, tooBig); code != http.StatusRequestEntityTooLarge {
			t.Fatalf("too big = %d", code)
		}
	}
	if code := run.post(t, []byte(`{"kind":"EventList","apiVersion":"v1"}`)); code != http.StatusBadRequest {
		t.Fatal("a different malformed batch was not rejected")
	}
	run.finish(t)
	_, w := result(t, st)
	if w.WebhookBatches != (rbac.WebhookBatches{Rejected: 3}) {
		t.Fatalf("batches = %+v, want 3 distinct rejections", w.WebhookBatches)
	}
}

// A push source records a gap when the collector starts long after the
// stored window ended, because the sender may have given up meanwhile.
func TestIdleGapAfterDowntime(t *testing.T) {
	for _, tc := range []struct {
		lastEvent time.Duration
		gaps      int
	}{{-2 * time.Minute, 1}, {-10 * time.Second, 0}} {
		st := openStore(t, t.TempDir())
		end := time.Now().Add(tc.lastEvent).UTC()
		if err := st.Flush(context.Background(), nil, rbac.Window{Cluster: "kind", Start: end, End: end, EventsSeen: 1},
			rbac.Cursor{Source: "webhook"}); err != nil {
			t.Fatal(err)
		}
		c := New(Config{Cluster: "kind", SourceID: "webhook", FlushInterval: time.Hour, IdleGap: time.Minute}, st)
		if err := c.Run(context.Background(), &source.File{Path: writeEmpty(t)}); err != nil {
			t.Fatal(err)
		}
		_, w := result(t, st)
		if len(w.Gaps) != tc.gaps {
			t.Fatalf("last event %s ago: gaps %+v", -tc.lastEvent, w.Gaps)
		}
	}
}

func writeEmpty(t *testing.T) string {
	t.Helper()
	path := t.TempDir() + "/audit.log"
	appendFile(t, path, nil)
	return path
}

// A batch whose commit finds the database locked gets 500 and the collector
// keeps running: the sender's retry commits it, counted once.
func TestWebhookBusyStoreIsRetried(t *testing.T) {
	lines := stream(40)
	first, second := lines[:20], lines[20:]
	wantU, wantW := uninterrupted(t, lines)
	st := &busyStore{dbStore: openStore(t, t.TempDir())}

	run := startWebhook(t, st)
	if code := run.post(t, eventList(first)); code != http.StatusOK {
		t.Fatalf("first batch = %d", code)
	}
	st.busy = 1
	if code := run.post(t, eventList(second)); code/100 == 2 {
		t.Fatalf("batch answered %d although its commit found the database locked", code)
	}
	if code := run.post(t, eventList(second)); code != http.StatusOK {
		t.Fatalf("retried batch = %d", code)
	}
	run.finish(t)
	gotU, gotW := result(t, st.dbStore)
	compare(t, gotU, withoutBatches(gotW), wantU, wantW)
	if gotW.WebhookBatches.Received != 2 {
		t.Errorf("received %d batches, want the 2 that were acknowledged", gotW.WebhookBatches.Received)
	}
}

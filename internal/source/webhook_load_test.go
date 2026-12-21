package source

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// realisticItem is a Metadata-level event shaped like the k3s API server's,
// about 1.4 KB.
func realisticItem(i int) string {
	return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"%08d-1f2e-4c3b-9a8d-0123456789ab",`+
		`"stage":"ResponseComplete","requestURI":"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager?timeout=5s",`+
		`"verb":"update","user":{"username":"system:kube-controller-manager","groups":["system:authenticated"],`+
		`"extra":{"authentication.kubernetes.io/credential-id":["X509SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}},`+
		`"sourceIPs":["172.18.0.2"],"userAgent":"kube-controller-manager/v1.35.5+k3s1 (linux/arm64) kubernetes/abcdef0/leader-election",`+
		`"objectRef":{"resource":"leases","namespace":"kube-system","name":"kube-controller-manager","uid":"0d8e4b5a-1c2d-4e5f-8a9b-0c1d2e3f4a5b",`+
		`"apiGroup":"coordination.k8s.io","apiVersion":"v1","resourceVersion":"123456"},"responseStatus":{"metadata":{},"code":200},`+
		`"requestReceivedTimestamp":"2026-12-14T09:00:00.000000Z","stageTimestamp":"2026-12-14T09:00:00.003000Z",`+
		`"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"system:kube-controller-manager\" `+
		`of ClusterRole \"system:kube-controller-manager\" to User \"system:kube-controller-manager\""}}`, i)
}

// filled is an EventList of items as close to limit bytes as they fit.
func filled(limit int, item func(i int) string) []byte {
	var b strings.Builder
	b.WriteString(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[`)
	for i := 0; ; i++ {
		it := item(i)
		if b.Len()+len(it)+3 > limit {
			break
		}
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(it)
	}
	b.WriteString("]}")
	return []byte(b.String())
}

// oneEvent is an EventList holding one event whose field is a list or map of
// as many tiny entries as fit in limit bytes: the most memory per body byte.
func oneEvent(limit int, prefix string, entry func(i int) string, suffix string) []byte {
	var b strings.Builder
	b.WriteString(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[{"auditID":"x","stage":"ResponseComplete",` + prefix)
	for i := 0; b.Len() < limit-len(suffix)-16; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(entry(i))
	}
	b.WriteString(suffix + `}]}`)
	return []byte(b.String())
}

func batchShapes(limit int) []struct {
	name string
	body []byte
} {
	return []struct {
		name string
		body []byte
	}{
		{"realistic events", filled(limit, realisticItem)},
		{"empty events", filled(limit, func(int) string { return `{}` })},
		{"one event, empty groups", oneEvent(limit, `"user":{"username":"u","groups":[`, func(int) string { return `""` }, `]}`)},
		{"one event, distinct groups", oneEvent(limit, `"user":{"username":"u","groups":[`, func(i int) string { return fmt.Sprintf(`"%x"`, i) }, `]}`)},
		{"one event, annotations", oneEvent(limit, `"annotations":{`, func(i int) string { return fmt.Sprintf(`"%x":""`, i) }, `}`)},
	}
}

// Batches beyond MaxConcurrent wait BusyWait for a slot, then get 429 with
// nothing read or emitted; the ones holding slots still commit.
func TestWebhookBusyAnswers429(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var codes []int
	throttled, emitted := 0, 0
	w := &Webhook{MaxConcurrent: 2, BusyWait: 100 * time.Millisecond,
		Commit:    func(context.Context) error { return nil },
		Throttled: func() { mu.Lock(); throttled++; mu.Unlock() },
		Answered:  func(code int) { mu.Lock(); codes = append(codes, code); mu.Unlock() },
	}
	h := w.handler(func(*auditv1.Event, rbac.Cursor) error {
		<-release
		mu.Lock()
		emitted++
		mu.Unlock()
		return nil
	})
	body := filled(defaultMaxBodyBytes, realisticItem)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
		})
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		mu.Lock()
		n := len(codes)
		mu.Unlock()
		if n == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d batches answered while two held the slots", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	slices.Sort(codes)
	if fmt.Sprint(codes) != "[200 200 429 429 429]" || throttled != 3 {
		t.Fatalf("codes %v, throttled %d", codes, throttled)
	}
	if per := strings.Count(string(body), `"auditID"`); emitted != per {
		t.Fatalf("emitted %d events, want one batch's %d (the duplicate batch is deduped)", emitted, per)
	}
}

// With the default cap and concurrency, MaxConcurrent batches of the worst
// shapes at once stay well inside the chart's 128 MiB limit. The numbers are
// recorded in docs/deploy.md.
func TestWebhookPeakMemoryAtLimits(t *testing.T) {
	if raceBuild {
		// Race instrumentation doubles some of these peaks and makes the test
		// 15 times slower; the budget is for the build that ships.
		t.Skip("measures the memory of a build without -race")
	}
	const budget = 96 << 20
	// The margin leaves room for the per-request auditID prefix below.
	for _, shape := range batchShapes(defaultMaxBodyBytes - 8<<10) {
		w := &Webhook{Commit: func(context.Context) error { return nil }}
		h := w.handler(func(*auditv1.Event, rbac.Cursor) error { return nil })
		reqs := make([]*http.Request, defaultMaxConcurrent)
		for i := range reqs {
			// Distinct bodies, so the dedupe set cannot skip the decoding.
			body := bytes.ReplaceAll(shape.body, []byte(`"auditID":"`), fmt.Appendf(nil, `"auditID":"%d`, i))
			reqs[i] = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		}
		runtime.GC()
		debug.FreeOSMemory()
		base := memSample()
		stop, peak := make(chan struct{}), make(chan memUse)
		go func() {
			var p memUse
			for {
				select {
				case <-stop:
					peak <- p
					return
				default:
				}
				s := memSample()
				p.heap, p.mapped = max(p.heap, s.heap), max(p.mapped, s.mapped)
				time.Sleep(100 * time.Microsecond)
			}
		}()
		var wg sync.WaitGroup
		for _, r := range reqs {
			wg.Go(func() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				if rec.Code != http.StatusOK {
					t.Errorf("%s: %d %s", shape.name, rec.Code, rec.Body)
				}
			})
		}
		wg.Wait()
		close(stop)
		p := <-peak
		heap, mapped := float64(p.heap-min(p.heap, base.heap))/(1<<20), float64(p.mapped-min(p.mapped, base.mapped))/(1<<20)
		t.Logf("%-28s %d x %.2f MiB: peak heap +%.1f MiB, peak Go memory +%.1f MiB", shape.name, len(reqs),
			float64(len(shape.body))/(1<<20), heap, mapped)
		if p.mapped-min(p.mapped, base.mapped) > budget {
			t.Errorf("%s: peak Go memory grew %.1f MiB, budget %d MiB", shape.name, mapped, budget>>20)
		}
	}
}

type memUse struct{ heap, mapped uint64 }

// memSample reads live heap objects and the memory the Go runtime holds from
// the OS (total minus released), which bounds its share of the RSS.
func memSample() memUse {
	s := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	return memUse{heap: s[0].Value.Uint64(), mapped: s[1].Value.Uint64() - s[2].Value.Uint64()}
}

package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const testLogGroup = "/aws/eks/demo/cluster"

// fakeCloudWatch speaks FilterLogEvents over the AWS JSON 1.1 protocol, as
// the SDK sends it, from a fakeLog. fail, when set, answers a call with an
// error status and type instead.
type fakeCloudWatch struct {
	log      *fakeLog
	mu       sync.Mutex
	fail     func(call int) (status int, errType string)
	calls    int
	requests []map[string]any
}

func (f *fakeCloudWatch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.log.mu.Lock()
	now := f.log.now
	f.log.mu.Unlock()
	w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if r.Method != http.MethodPost || r.Header.Get("X-Amz-Target") != "Logs_20140328.FilterLogEvents" ||
		!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"__type":"UnknownOperationException","message":"%s %s"}`, r.Method, r.Header.Get("X-Amz-Target"))
		return
	}
	body, _ := io.ReadAll(r.Body)
	var in struct {
		LogGroupName, LogStreamNamePrefix, NextToken string
		StartTime, EndTime                           int64
	}
	var raw map[string]any
	if json.Unmarshal(body, &in) != nil || json.Unmarshal(body, &raw) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls++
	call := f.calls
	f.requests = append(f.requests, raw)
	fail := f.fail
	f.mu.Unlock()
	if fail != nil {
		if status, typ := fail(call); status != 0 {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"__type":%q,"message":"failed on purpose"}`, typ)
			return
		}
	}
	if in.LogGroupName != testLogGroup {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"__type":"ResourceNotFoundException","message":"The specified log group does not exist."}`)
		return
	}
	page, _ := f.log.Search(r.Context(), in.StartTime, in.EndTime, in.NextToken)
	type event struct {
		EventID       string `json:"eventId"`
		IngestionTime int64  `json:"ingestionTime"`
		LogStreamName string `json:"logStreamName"`
		Message       string `json:"message"`
		Timestamp     int64  `json:"timestamp"`
	}
	out := struct {
		Events    []event `json:"events"`
		NextToken string  `json:"nextToken,omitempty"`
	}{Events: []event{}, NextToken: page.Next}
	for i, rec := range page.Records {
		// Two streams: the API server's log rotates to a new stream.
		stream := fmt.Sprintf("%s%032x", eksAuditStreamPrefix, i%2)
		out.Events = append(out.Events, event{rec.ID, rec.Arrived, stream, rec.Message, rec.Time})
	}
	_ = json.NewEncoder(w).Encode(out)
}

func newCloudWatch(t *testing.T, f *fakeCloudWatch) *CloudWatch {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	client := cloudwatchlogs.New(cloudwatchlogs.Options{
		Region:       "us-west-2",
		BaseEndpoint: aws.String(srv.URL),
		Credentials:  credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "not-a-secret", ""),
		Retryer:      aws.NopRetryer{},
		HTTPClient:   srv.Client(),
	})
	return &CloudWatch{Client: client, Region: "us-west-2", LogGroup: testLogGroup}
}

func TestCloudWatchSearch(t *testing.T) {
	now := cloudT0.Add(time.Hour)
	recs := []Record{rec("a", cloudT0, time.Second, "get"), rec("b", cloudT0.Add(time.Minute), time.Second, "list"), rec("c", cloudT0.Add(2*time.Minute), time.Second, "watch")}
	fake := &fakeCloudWatch{log: &fakeLog{now: now, records: recs, size: 1, empty: 2}}
	cw := newCloudWatch(t, fake)
	if cw.ID() != "eks:us-west-2//aws/eks/demo/cluster" {
		t.Errorf("ID = %q", cw.ID())
	}
	var got []Record
	pages, token := 0, ""
	for {
		page, err := cw.Search(context.Background(), cloudT0.UnixMilli(), now.UnixMilli(), token)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if !page.Clock.Equal(now) {
			t.Fatalf("clock %s, want %s from the Date header", page.Clock, now)
		}
		got = append(got, page.Records...)
		if token = page.Next; token == "" {
			break
		}
	}
	if len(got) != 3 || pages != 9 || got[0] != recs[0] || got[2] != recs[2] {
		t.Fatalf("%d pages, records %+v", pages, got)
	}
	first := fake.requests[0]
	if first["logGroupName"] != testLogGroup || first["logStreamNamePrefix"] != "kube-apiserver-audit-" ||
		first["startTime"] != float64(cloudT0.UnixMilli()) || first["endTime"] != float64(now.UnixMilli()) || first["nextToken"] != nil {
		t.Errorf("request %v", first)
	}
}

func TestCloudWatchErrors(t *testing.T) {
	for _, tc := range []struct {
		status    int
		errType   string
		retryable bool
	}{
		{400, "ThrottlingException", true},
		{400, "LimitExceededException", true},
		{400, "RequestThrottledException", true},
		{500, "ServiceUnavailableException", true},
		{503, "InternalFailure", true},
		{400, "AccessDeniedException", false},
		{400, "ResourceNotFoundException", false},
		{400, "InvalidParameterException", false},
	} {
		fake := &fakeCloudWatch{log: &fakeLog{now: cloudT0}, fail: func(int) (int, string) { return tc.status, tc.errType }}
		_, err := newCloudWatch(t, fake).Search(context.Background(), 0, 1, "")
		var retry *RetryableError
		if errors.As(err, &retry) != tc.retryable || !strings.Contains(err.Error(), tc.errType) {
			t.Errorf("%d %s: err %v, retryable %v", tc.status, tc.errType, err, errors.As(err, &retry))
		}
	}
}

// CloudWatch may answer without an event ID. The ID made in its place must
// be the same on every search, or overlapping searches count a request twice,
// and must differ between streams, or one stream's request hides another's.
func TestCloudWatchNamesRecordsWithoutAnID(t *testing.T) {
	now := cloudT0.Add(time.Hour)
	same := rec("", cloudT0, time.Second, "get")
	recs := []Record{same, same, rec("kept", cloudT0.Add(time.Minute), time.Second, "list")}
	cw := newCloudWatch(t, &fakeCloudWatch{log: &fakeLog{now: now, records: recs}})
	ids := func() []string {
		page, err := cw.Search(context.Background(), cloudT0.UnixMilli(), now.UnixMilli(), "")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range page.Records {
			ids = append(ids, r.ID)
		}
		return ids
	}
	first, again := ids(), ids()
	if len(first) != 3 || first[0] == "" || first[0] == first[1] || len(first[0]) != 24 || first[2] != "kept" {
		t.Fatalf("ids %q: want two distinct made-up IDs for the two streams and the given one kept", first)
	}
	if !slices.Equal(first, again) {
		t.Fatalf("ids changed between searches: %q, then %q", first, again)
	}
}

func TestCloudWatchCanceledSearchIsNotRetried(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := newCloudWatch(t, &fakeCloudWatch{log: &fakeLog{now: cloudT0}}).Search(ctx, 0, 1, "")
	var retry *RetryableError
	if !errors.Is(err, context.Canceled) || errors.As(err, &retry) {
		t.Fatalf("err = %v, want the context's error and no retry", err)
	}
}

// The two passes over the real client: throttled every third call, pages
// of two with empty pages between, records late enough for the late pass.
func TestCloudOverCloudWatch(t *testing.T) {
	recs, want := lateRecords()
	fake := &fakeCloudWatch{log: &fakeLog{records: recs, size: 2, empty: 1},
		fail: func(n int) (int, string) {
			if n%3 == 0 {
				return 400, "ThrottlingException"
			}
			return 0, ""
		}}
	cw := newCloudWatch(t, fake)
	r := &cloudRun{}
	cursor := rbac.Cursor{}
	for now := cloudT0; !now.After(cloudT0.Add(2 * time.Hour)); now = now.Add(5 * time.Minute) {
		fake.log.set(now)
		c := newCloud(fake.log, r, lateness)
		c.Search = cw
		if err := c.Run(context.Background(), cursor, r.emit(fake.log)); err != nil {
			t.Fatalf("round at %s: %v", now, err)
		}
		cursor = r.commits[len(r.commits)-1].cursor
	}
	got := counts(r.ids)
	for id, n := range want {
		if got[id] != n {
			t.Errorf("%s emitted %d times", id, got[id])
		}
	}
	if len(got) != len(want) {
		t.Errorf("emitted %v", got)
	}
}

// A connection that stalls fails the search, which Cloud retries, instead of
// holding the collector while /healthz answers 200.
func TestNewEKSTimesOutAStalledSearch(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	none := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_PROFILE": "",
		"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "not-a-secret", "AWS_SESSION_TOKEN": "",
		"AWS_REGION": "us-west-2", "AWS_ENDPOINT_URL": srv.URL} {
		t.Setenv(k, v)
	}
	cw, err := NewEKS(context.Background(), "", "demo", "")
	if err != nil {
		t.Fatal(err)
	}
	hc, ok := cw.Client.Options().HTTPClient.(*awshttp.BuildableClient)
	if !ok {
		t.Fatalf("the AWS client's HTTP client is a %T", cw.Client.Options().HTTPClient)
	}
	if hc.GetTimeout() <= 0 || hc.GetTimeout() > 2*time.Minute {
		t.Fatalf("the AWS client's request timeout is %v, want at most 2m: a stalled connection hangs the collector", hc.GetTimeout())
	}
	// The same client with a shorter timeout, so the test does not wait for it.
	cw.Client = cloudwatchlogs.New(cw.Client.Options(), func(o *cloudwatchlogs.Options) { o.HTTPClient = hc.WithTimeout(100 * time.Millisecond) })
	_, err = cw.Search(context.Background(), 0, 1, "")
	var retry *RetryableError
	if !errors.As(err, &retry) {
		t.Fatalf("a stalled search returned %v, want a retryable error", err)
	}
}

func TestCloudWatchMissingLogGroup(t *testing.T) {
	fake := &fakeCloudWatch{log: &fakeLog{now: cloudT0}}
	cw := newCloudWatch(t, fake)
	cw.LogGroup = "/aws/eks/other/cluster"
	r := &cloudRun{}
	c := newCloud(fake.log, r, lateness)
	c.Search = cw
	err := c.Run(context.Background(), rbac.Cursor{}, r.emit(fake.log))
	if err == nil || !strings.Contains(err.Error(), "ResourceNotFoundException") {
		t.Fatalf("err = %v", err)
	}
}

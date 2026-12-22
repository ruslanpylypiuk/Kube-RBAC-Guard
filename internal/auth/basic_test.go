package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func bcryptHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestBasicAcceptsOnlyBcrypt(t *testing.T) {
	good := bcryptHash(t, "pw")
	if _, err := NewBasic([]byte("# team\n\nalice:" + good + "\nbob:$2a$" + good[4:] + "\ncarol:$2b$" + good[4:] + "\n")); err != nil {
		t.Fatalf("bcrypt file refused: %v", err)
	}
	for name, file := range map[string]string{
		"SHA1":             "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
		"Apache MD5":       "alice:$apr1$r31.....$HqJZimcKQFAMYayBlzkrA/",
		"crypt":            "alice:rqXexS6ZhobKA",
		"SHA-512 crypt":    "alice:$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/",
		"plain":            "alice:secret",
		"bcrypt bad cost":  "alice:$2y$99" + good[6:],
		"bcrypt truncated": "alice:" + good[:20],
		"duplicate user":   "alice:" + good + "\nalice:" + good,
		"no user":          ":" + good,
		"no hash":          "alice",
		"hash first":       good + ":alice",
		"password first":   "s3cret:alice",
		"password as user": "s3cret:" + good + "\ns3cret:" + good,
		"empty":            "",
		"comments only":    "# nobody\n",
		"one bad of two":   "alice:" + good + "\nbob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
	} {
		if _, err := NewBasic([]byte(file)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "W6ph5") || strings.Contains(err.Error(), good[7:]) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error leaks the file: %v", name, err)
		}
	}
}

type countingBasic struct {
	*Basic
	calls   atomic.Int32
	running atomic.Int32
	peak    atomic.Int32
	gate    chan struct{}
	now     time.Time
}

func newCountingBasic(t *testing.T, htpasswd string) *countingBasic {
	t.Helper()
	b, err := NewBasic([]byte(htpasswd))
	if err != nil {
		t.Fatal(err)
	}
	c := &countingBasic{Basic: b, now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
	compare := b.compare
	b.now = func() time.Time { return c.now }
	b.compare = func(hash, pw []byte) error {
		c.calls.Add(1)
		n := c.running.Add(1)
		for p := c.peak.Load(); n > p && !c.peak.CompareAndSwap(p, n); p = c.peak.Load() {
		}
		if c.gate != nil {
			<-c.gate
		}
		defer c.running.Add(-1)
		return compare(hash, pw)
	}
	return c
}

func basicRequest(user, password string) *http.Request {
	r := httptest.NewRequest("GET", "/api/v1/view", nil)
	if user != "" || password != "" {
		r.SetBasicAuth(user, password)
	}
	return r
}

func TestBasicSignIn(t *testing.T) {
	b := newCountingBasic(t, "alice:"+bcryptHash(t, "s3cret"))
	h := b.Handler(ok)

	w := serve(h, basicRequest("", ""))
	if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("no credentials: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if got := serve(h, basicRequest("alice", "wrong")).Code; got != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", got)
	}
	// An unknown user costs a bcrypt check too, so timing does not tell
	// whether the user exists.
	before := b.calls.Load()
	if got := serve(h, basicRequest("mallory", "s3cret")).Code; got != http.StatusUnauthorized {
		t.Errorf("unknown user: %d", got)
	}
	if b.calls.Load() != before+1 {
		t.Error("an unknown user skipped the bcrypt check")
	}
	if got := serve(h, basicRequest("alice", "s3cret")).Code; got != http.StatusOK {
		t.Errorf("right password: %d", got)
	}
}

// A verified credential skips bcrypt for five minutes; a failed one never
// does, and a cached password does not admit a different one.
func TestBasicCachesVerifiedCredentials(t *testing.T) {
	b := newCountingBasic(t, "alice:"+bcryptHash(t, "s3cret"))
	h := b.Handler(ok)
	for range 3 {
		if got := serve(h, basicRequest("alice", "s3cret")).Code; got != http.StatusOK {
			t.Fatalf("right password: %d", got)
		}
	}
	if n := b.calls.Load(); n != 1 {
		t.Fatalf("bcrypt ran %d times for one credential, want 1", n)
	}
	for range 2 {
		serve(h, basicRequest("alice", "s3cret "))
	}
	if n := b.calls.Load(); n != 3 {
		t.Fatalf("failed checks were cached: bcrypt ran %d times, want 3", n)
	}
	b.now = b.now.Add(basicCacheTTL - time.Second)
	serve(h, basicRequest("alice", "s3cret"))
	if n := b.calls.Load(); n != 3 {
		t.Fatalf("cache expired early: %d", n)
	}
	b.now = b.now.Add(2 * time.Second)
	if got := serve(h, basicRequest("alice", "s3cret")).Code; got != http.StatusOK || b.calls.Load() != 4 {
		t.Fatalf("after expiry: %d, bcrypt ran %d times, want 4", got, b.calls.Load())
	}
}

// Many failed logins at once run at most two bcrypt checks; the rest wait
// and are all answered.
func TestBasicLimitsConcurrentBcrypt(t *testing.T) {
	b := newCountingBasic(t, "alice:"+bcryptHash(t, "s3cret"))
	b.gate = make(chan struct{})
	h := b.Handler(ok)
	const attempts = 8
	var wg sync.WaitGroup
	codes := make(chan int, attempts)
	for i := range attempts {
		wg.Go(func() { codes <- serve(h, basicRequest("alice", "guess"+string(rune('a'+i)))).Code })
	}
	for b.running.Load() < basicConcurrency {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if n := b.running.Load(); n != basicConcurrency {
		t.Errorf("%d bcrypt checks running, want %d", n, basicConcurrency)
	}
	close(b.gate)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusUnauthorized {
			t.Errorf("guess answered %d", c)
		}
	}
	if p := b.peak.Load(); p > basicConcurrency {
		t.Errorf("peak %d concurrent bcrypt checks, want at most %d", p, basicConcurrency)
	}
	if n := b.calls.Load(); n != attempts {
		t.Errorf("%d checks for %d attempts", n, attempts)
	}
}

// The cache key of a credential differs between processes, so one read from
// memory cannot be matched against hashes of guessed passwords.
func TestBasicCacheKeysAreSecretPerProcess(t *testing.T) {
	file := "alice:" + bcryptHash(t, "s3cret")
	first, second := newCountingBasic(t, file), newCountingBasic(t, file)
	for _, b := range []*countingBasic{first, second} {
		if got := serve(b.Handler(ok), basicRequest("alice", "s3cret")).Code; got != http.StatusOK || len(b.verified) != 1 {
			t.Fatalf("sign-in: %d, %d credentials cached, want 1", got, len(b.verified))
		}
	}
	for k := range first.verified {
		if _, same := second.verified[k]; same {
			t.Error("two processes cache one credential under the same key")
		}
	}
}

func TestCredentialKeyIsUnambiguous(t *testing.T) {
	b := newCountingBasic(t, "alice:"+bcryptHash(t, "s3cret"))
	if b.credentialKey("ab", "c") == b.credentialKey("a", "bc") {
		t.Fatal("user and password boundary is not part of the key")
	}
}

package auth

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	// basicCacheTTL is how long a verified credential skips bcrypt.
	basicCacheTTL = 5 * time.Minute
	// basicConcurrency caps bcrypt checks running at once; others wait.
	basicConcurrency = 2
)

// Basic checks HTTP Basic credentials against bcrypt hashes. A verified
// credential is remembered by its HMAC-SHA-256, under a random key made at
// start, for basicCacheTTL, so bcrypt runs once per user and password, not per
// request. At most basicConcurrency checks run at once, so failed attempts
// cost at most that many cores and lock nobody out.
type Basic struct {
	users map[string][]byte
	// dummy is checked for an unknown user, so a reply does not reveal
	// whether the user exists.
	dummy []byte
	sem   chan struct{}

	cacheKey []byte
	mu       sync.Mutex
	verified map[[sha256.Size]byte]time.Time

	now     func() time.Time
	compare func(hash, password []byte) error
}

// NewBasic parses an htpasswd file. Every entry must be a bcrypt hash
// ($2a$, $2b$ or $2y$, as `htpasswd -B` writes); any other hash type is
// refused, as is a file without users. An error names the line and never
// quotes it: with the fields swapped, the user is a password or a hash.
func NewBasic(htpasswd []byte) (*Basic, error) {
	b := &Basic{
		users:    map[string][]byte{},
		sem:      make(chan struct{}, basicConcurrency),
		cacheKey: make([]byte, sha256.Size),
		verified: map[[sha256.Size]byte]time.Time{},
		now:      time.Now,
		compare:  bcrypt.CompareHashAndPassword,
	}
	rand.Read(b.cacheKey)
	sc := bufio.NewScanner(bytes.NewReader(htpasswd))
	cost := bcrypt.MinCost
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok || user == "" {
			return nil, fmt.Errorf("htpasswd line %d: want user:hash", n)
		}
		if _, dup := b.users[user]; dup {
			return nil, fmt.Errorf("htpasswd line %d: the user is already listed above", n)
		}
		if !strings.HasPrefix(hash, "$2a$") && !strings.HasPrefix(hash, "$2b$") && !strings.HasPrefix(hash, "$2y$") {
			return nil, fmt.Errorf("htpasswd line %d: no bcrypt hash after the user; only bcrypt is accepted (htpasswd -B)", n)
		}
		c, err := bcrypt.Cost([]byte(hash))
		if err != nil {
			return nil, fmt.Errorf("htpasswd line %d: %w", n, err)
		}
		cost = max(cost, c)
		b.users[user] = []byte(hash)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(b.users) == 0 {
		return nil, fmt.Errorf("htpasswd has no users")
	}
	// The highest cost in the file, so an unknown user is never the fastest answer.
	dummy, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), cost)
	if err != nil {
		return nil, err
	}
	b.dummy = dummy
	return b, nil
}

func (*Basic) Name() string { return "basic" }

func (b *Basic) Handler(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || !b.check(r, user, password) {
			w.Header().Set("WWW-Authenticate", `Basic realm="KubeRBACGuard", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		app.ServeHTTP(w, withUser(r, user))
	})
}

func (b *Basic) check(r *http.Request, user, password string) bool {
	key := b.credentialKey(user, password)
	now := b.now()
	b.mu.Lock()
	until, ok := b.verified[key]
	b.mu.Unlock()
	if ok && now.Before(until) {
		return true
	}

	hash, known := b.users[user]
	if !known {
		hash = b.dummy
	}
	select {
	case b.sem <- struct{}{}:
	case <-r.Context().Done():
		return false
	}
	err := b.compare(hash, []byte(password))
	<-b.sem
	if err != nil || !known {
		return false
	}

	now = b.now()
	b.mu.Lock()
	for k, t := range b.verified {
		if !now.Before(t) {
			delete(b.verified, k)
		}
	}
	b.verified[key] = now.Add(basicCacheTTL)
	b.mu.Unlock()
	return true
}

// credentialKey length-prefixes the user, so no two credentials share a key.
func (b *Basic) credentialKey(user, password string) [sha256.Size]byte {
	h := hmac.New(sha256.New, b.cacheKey)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(user))))
	h.Write([]byte(user))
	h.Write([]byte(password))
	var k [sha256.Size]byte
	h.Sum(k[:0])
	return k
}

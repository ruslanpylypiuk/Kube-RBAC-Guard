//go:build unix

package source

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func ev(id string) string {
	return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":%q,"stage":"ResponseComplete","verb":"get","requestURI":"/healthz","user":{"username":"u"}}`+"\n", id)
}

func evs(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(ev(fmt.Sprintf("%s%d", prefix, i)))
	}
	return b.String()
}

func ids(prefix string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%s%d", prefix, i))
	}
	return out
}

func write(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func rotate(t *testing.T, path, stamp string) {
	t.Helper()
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), "audit-"+stamp+".log")); err != nil {
		t.Fatal(err)
	}
}

type recorder struct {
	mu     sync.Mutex
	ids    []string
	nils   int
	cursor rbac.Cursor
	gaps   []string
}

func (r *recorder) emit(e *auditv1.Event, c rbac.Cursor) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e == nil {
		r.nils++
	} else {
		r.ids = append(r.ids, string(e.AuditID))
	}
	r.cursor = c
	return nil
}

func (r *recorder) seen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ids)
}

func run(t *testing.T, f *File, from rbac.Cursor) *recorder {
	t.Helper()
	r := &recorder{}
	f.Gap = func(m string) { r.gaps = append(r.gaps, m) }
	if err := f.Run(context.Background(), from, r.emit); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPartialLineWaitsForItsEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	full := ev("b")
	write(t, path, ev("a")+full[:20])
	f := &File{Path: path}
	r := run(t, f, rbac.Cursor{})
	if !slices.Equal(r.ids, []string{"a"}) {
		t.Fatalf("got %v", r.ids)
	}
	write(t, path, full[20:]+"not json\n")
	r2 := run(t, f, r.cursor)
	if !slices.Equal(r2.ids, []string{"b"}) || r2.nils != 1 {
		t.Fatalf("got %v and %d malformed", r2.ids, r2.nils)
	}
}

func TestResumeAcrossRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	f := &File{Path: path}
	write(t, path, evs("a", 3))
	first := run(t, f, rbac.Cursor{})

	// Written after the checkpoint, then rotated away, twice, while stopped.
	write(t, path, evs("b", 2))
	rotate(t, path, "2026-12-14T09-00-00.000")
	write(t, path, evs("c", 2))
	rotate(t, path, "2026-12-14T09-10-00.000")
	write(t, path, evs("d", 2))

	second := run(t, f, first.cursor)
	want := slices.Concat(ids("b", 2), ids("c", 2), ids("d", 2))
	if !slices.Equal(second.ids, want) || len(second.gaps) != 0 {
		t.Fatalf("got %v gaps %v, want %v", second.ids, second.gaps, want)
	}
	write(t, path, evs("e", 1))
	third := run(t, f, second.cursor)
	if !slices.Equal(third.ids, ids("e", 1)) {
		t.Fatalf("got %v", third.ids)
	}
}

func TestFollowAcrossRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	write(t, path, evs("a", 2))
	f := &File{Path: path, Follow: true, PollInterval: 5 * time.Millisecond}
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx, rbac.Cursor{}, r.emit) }()

	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for r.seen() < n {
			if time.Now().After(deadline) {
				t.Fatalf("saw %d events, want %d", r.seen(), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(2)
	write(t, path, evs("b", 2))
	rotate(t, path, "2026-12-14T09-00-00.000")
	write(t, path, evs("c", 2))
	waitFor(6)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(ids("a", 2), ids("b", 2), ids("c", 2))
	if !slices.Equal(r.ids, want) {
		t.Fatalf("got %v, want %v", r.ids, want)
	}
}

func TestLostPositionIsAGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	f := &File{Path: path}
	write(t, path, evs("a", 2))
	first := run(t, f, rbac.Cursor{})

	// The rotated file was deleted before we resumed.
	rotate(t, path, "2026-12-14T09-00-00.000")
	os.Remove(filepath.Join(filepath.Dir(path), "audit-2026-12-14T09-00-00.000.log"))
	write(t, path, evs("b", 1))
	r := run(t, f, first.cursor)
	if !slices.Equal(r.ids, ids("b", 1)) || len(r.gaps) != 1 {
		t.Fatalf("got %v gaps %v", r.ids, r.gaps)
	}

	// Same inode, different content: the file was replaced in place.
	var pos Position
	if err := json.Unmarshal(r.cursor.Position, &pos); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(evs("z", 3)), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := run(t, f, r.cursor)
	if !slices.Equal(r2.ids, ids("z", 3)) || len(r2.gaps) != 1 {
		t.Fatalf("got %v gaps %v", r2.ids, r2.gaps)
	}
}

func TestStartAtEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	write(t, path, evs("old", 3)+`{"partial`)
	f := &File{Path: path, StartAtEnd: true, Follow: true, PollInterval: 5 * time.Millisecond}
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx, rbac.Cursor{}, r.emit) }()
	time.Sleep(20 * time.Millisecond)
	write(t, path, "\n"+evs("new", 1))
	for deadline := time.Now().Add(5 * time.Second); r.seen() < 1 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The line that was partial at start is read once complete, and is not JSON.
	if r.nils != 1 || !slices.Equal(r.ids, ids("new", 1)) {
		t.Fatalf("got %v and %d malformed", r.ids, r.nils)
	}
}

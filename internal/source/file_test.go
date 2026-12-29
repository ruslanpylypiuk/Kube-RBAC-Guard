//go:build unix

package source

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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

// A line the writer left unfinished when it rotated the file never ends: it
// is counted as malformed, so the loss shows, and reading goes on in the
// new file without counting it again.
func TestCutLineInARotatedFileIsCountedOnce(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("compressed %v", compressed), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			f := &File{Path: path}
			write(t, path, ev("a")+ev("b")[:30])
			first := run(t, f, rbac.Cursor{})
			if !slices.Equal(first.ids, []string{"a"}) || first.nils != 0 {
				t.Fatalf("before rotation: %v and %d malformed", first.ids, first.nils)
			}
			const stamp = "2026-12-14T09-00-00.000"
			rotate(t, path, stamp)
			if compressed {
				gzipFile(t, filepath.Join(filepath.Dir(path), "audit-"+stamp+".log"), false)
			}
			write(t, path, ev("c"))
			second := run(t, f, first.cursor)
			if !slices.Equal(second.ids, []string{"c"}) || second.nils != 1 || len(second.gaps) != 0 {
				t.Fatalf("after rotation: %v, %d malformed, gaps %v", second.ids, second.nils, second.gaps)
			}
			if third := run(t, f, second.cursor); len(third.ids) != 0 || third.nils != 0 {
				t.Fatalf("read again: %v and %d malformed", third.ids, third.nils)
			}
		})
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

// follow runs f in follow mode until stop is called.
func follow(t *testing.T, f *File, from rbac.Cursor) (r *recorder, stop func()) {
	t.Helper()
	r = &recorder{}
	f.Follow = true
	f.Gap = func(m string) { r.mu.Lock(); r.gaps = append(r.gaps, m); r.mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx, from, r.emit) }()
	return r, func() {
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// settle waits until r has seen n events, then a few more polls for any it
// should not see.
func (r *recorder) settle(t *testing.T, n int, poll time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); r.seen() < n; time.Sleep(poll) {
		if time.Now().After(deadline) {
			t.Fatalf("saw %d events, want %d", r.seen(), n)
		}
	}
	time.Sleep(10 * poll)
}

// gzipFile does what --audit-log-compress does to a rotated backup: it
// writes <backup>.gz, then removes the backup unless keep is set.
func gzipFile(t *testing.T, path string, keep bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".gz", b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if keep {
		return
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestResumeAcrossCompressedRotation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		compress []string
	}{
		{"middle backup compressed", []string{"", "gz"}},
		{"every backup compressed", []string{"gz", "gz"}},
		{"backup being compressed", []string{"plain and gz", "gz"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			f := &File{Path: path}
			write(t, path, evs("a", 2))
			first := run(t, f, rbac.Cursor{})

			stamps := []string{"2026-12-14T09-00-00.000", "2026-12-14T09-10-00.000"}
			write(t, path, evs("b", 2))
			rotate(t, path, stamps[0])
			write(t, path, evs("c", 5))
			rotate(t, path, stamps[1])
			write(t, path, evs("d", 2))
			for i, stamp := range stamps {
				if tc.compress[i] != "" {
					gzipFile(t, filepath.Join(dir, "audit-"+stamp+".log"), tc.compress[i] == "plain and gz")
				}
			}

			second := run(t, f, first.cursor)
			want := slices.Concat(ids("b", 2), ids("c", 5), ids("d", 2))
			if !slices.Equal(second.ids, want) || len(second.gaps) != 0 {
				t.Fatalf("got %v gaps %v, want %v", second.ids, second.gaps, want)
			}
		})
	}
}

// A first line longer than the part of it that identifies the file does not
// make every poll take the file for a replaced one, and still identifies the
// file once it is compressed.
func TestLongFirstLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	long := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"long","stage":"ResponseComplete","verb":"get","requestURI":"/healthz","user":{"username":"u"},"annotations":{"pad":%q}}`+"\n", strings.Repeat("x", 1<<20))
	write(t, path, long+evs("a", 1))
	f := &File{Path: path, PollInterval: 5 * time.Millisecond}
	r, stop := follow(t, f, rbac.Cursor{})
	r.settle(t, 2, f.PollInterval)
	stop()
	if want := []string{"long", "a0"}; !slices.Equal(r.ids, want) || len(r.gaps) != 0 {
		t.Fatalf("got %d events %v... and %d gaps, want %v", len(r.ids), r.ids[:min(len(r.ids), 4)], len(r.gaps), want)
	}

	write(t, path, evs("b", 1))
	rotate(t, path, "2026-12-14T09-00-00.000")
	gzipFile(t, filepath.Join(dir, "audit-2026-12-14T09-00-00.000.log"), false)
	write(t, path, evs("c", 1))
	f.Follow = false
	r2 := run(t, f, r.cursor)
	if want := slices.Concat(ids("b", 1), ids("c", 1)); !slices.Equal(r2.ids, want) || len(r2.gaps) != 0 {
		t.Fatalf("resumed: got %v gaps %v, want %v", r2.ids, r2.gaps, want)
	}
}

// Copy-and-truncate rotation that writes past the old offset before the next
// poll: the new content is read once from its start, with a gap for the lines
// the copy took.
func TestTruncatedAndRewrittenPastOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	write(t, path, evs("old", 2))
	f := &File{Path: path, PollInterval: 20 * time.Millisecond}
	r, stop := follow(t, f, rbac.Cursor{})
	r.settle(t, 2, f.PollInterval)

	// A longer first line, so the old offset falls inside a line.
	if err := os.WriteFile(path, []byte(ev("replaced")+evs("new", 5)), 0o600); err != nil {
		t.Fatal(err)
	}
	r.settle(t, 8, f.PollInterval)
	stop()
	want := slices.Concat(ids("old", 2), []string{"replaced"}, ids("new", 5))
	if !slices.Equal(r.ids, want) || r.nils != 0 || len(r.gaps) != 1 {
		t.Fatalf("got %v, %d malformed, gaps %v; want %v and one gap", r.ids, r.nils, r.gaps, want)
	}
}

// A rewrite in place that lands after the check before a read, and before
// the read, is still caught: nothing is read from under the old offset.
func TestRewriteBetweenCheckAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	write(t, path, evs("old", 2))
	f := &File{Path: path}
	first := run(t, f, rbac.Cursor{})
	cur, err := f.resume(first.cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.file.Close()
	// A longer first line, so the old offset falls inside a line.
	if err := os.WriteFile(path, []byte(ev("replaced")+evs("new", 5)), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &recorder{}
	f.Gap = func(m string) { r.gaps = append(r.gaps, m) }
	if err := f.drain(context.Background(), cur, r.emit); err != nil {
		t.Fatal(err)
	}
	want := slices.Concat([]string{"replaced"}, ids("new", 5))
	if !slices.Equal(r.ids, want) || r.nils != 0 || len(r.gaps) != 1 {
		t.Fatalf("got %v, %d malformed, gaps %v; want %v and one gap", r.ids, r.nils, r.gaps, want)
	}
}

// A backup deleted while it is read is followed by the next file in rotation
// order, not by an older one that shares its mtime.
func TestDeletedBackupContinuesWithTheNextFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	older := filepath.Join(dir, "audit-2026-12-14T10-00-00.000.log")
	current := filepath.Join(dir, "audit-2026-12-14T10-00-01.000.log")
	write(t, older, evs("old", 2))
	write(t, path, evs("cur", 1))
	f := &File{Path: path}
	first := run(t, f, rbac.Cursor{})
	write(t, path, ev("cur1"))
	if err := os.Rename(path, current); err != nil {
		t.Fatal(err)
	}
	mod := time.Date(2026, 12, 14, 10, 0, 1, 0, time.UTC)
	for _, p := range []string{older, current} {
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}

	r := &recorder{}
	f.Gap = func(m string) { r.gaps = append(r.gaps, m) }
	err := f.Run(context.Background(), first.cursor, func(e *auditv1.Event, c rbac.Cursor) error {
		if e != nil && e.AuditID == "cur1" {
			// Pruned while open; the live file has moved on.
			if err := os.Remove(current); err != nil {
				return err
			}
			write(t, path, evs("live", 2))
			if err := os.Chtimes(path, mod, mod); err != nil {
				return err
			}
		}
		return r.emit(e, c)
	})
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Concat([]string{"cur1"}, ids("live", 2))
	if !slices.Equal(r.ids, want) || len(r.gaps) != 0 {
		t.Fatalf("got %v gaps %v, want %v", r.ids, r.gaps, want)
	}
}

func TestFollowAcrossCompressedRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	f := &File{Path: path, PollInterval: 5 * time.Millisecond}
	rotateAndCompress := func(stamp string) {
		rotate(t, path, stamp)
		gzipFile(t, filepath.Join(dir, "audit-"+stamp+".log"), false)
	}

	// The file being read is compressed under a new inode; it is not read twice.
	write(t, path, evs("a", 2))
	r, stop := follow(t, f, rbac.Cursor{})
	r.settle(t, 2, f.PollInterval)
	write(t, path, evs("b", 2))
	rotateAndCompress("2026-12-14T09-00-00.000")
	r.settle(t, 4, f.PollInterval)
	write(t, path, evs("c", 2))
	r.settle(t, 6, f.PollInterval)
	stop()
	if want := slices.Concat(ids("a", 2), ids("b", 2), ids("c", 2)); !slices.Equal(r.ids, want) || len(r.gaps) != 0 {
		t.Fatalf("got %v gaps %v, want %v", r.ids, r.gaps, want)
	}

	// Resumed into a .gz backup while the live file is missing for a moment.
	write(t, path, evs("d", 2))
	rotateAndCompress("2026-12-14T09-10-00.000")
	r2, stop := follow(t, f, r.cursor)
	r2.settle(t, 2, f.PollInterval)
	write(t, path, evs("e", 1))
	r2.settle(t, 3, f.PollInterval)
	stop()
	if want := slices.Concat(ids("d", 2), ids("e", 1)); !slices.Equal(r2.ids, want) || len(r2.gaps) != 0 {
		t.Fatalf("resumed: got %v gaps %v, want %v", r2.ids, r2.gaps, want)
	}
}

// A first start from the beginning reads the rotated backups, oldest first
// and compressed or not, before the live file. Starting at the end reads none.
func TestFirstStartReadsBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	write(t, path, evs("a", 2))
	rotate(t, path, "2026-12-14T09-00-00.000")
	gzipFile(t, filepath.Join(dir, "audit-2026-12-14T09-00-00.000.log"), false)
	write(t, path, evs("b", 3))
	rotate(t, path, "2026-12-14T09-10-00.000")
	write(t, path, evs("c", 2))

	f := &File{Path: path}
	r := run(t, f, rbac.Cursor{})
	if want := slices.Concat(ids("a", 2), ids("b", 3), ids("c", 2)); !slices.Equal(r.ids, want) || len(r.gaps) != 0 {
		t.Fatalf("got %v gaps %v, want %v", r.ids, r.gaps, want)
	}
	write(t, path, evs("d", 1))
	if again := run(t, f, r.cursor); !slices.Equal(again.ids, ids("d", 1)) {
		t.Fatalf("resumed with %v", again.ids)
	}
	if end := run(t, &File{Path: path, StartAtEnd: true}, rbac.Cursor{}); len(end.ids) != 0 {
		t.Fatalf("starting at the end read %v", end.ids)
	}
}

// The same log reached through another path, such as its directory mounted
// elsewhere, resumes from the position saved under the old path. A position
// in another log, or of another kind of source, is not taken.
func TestAdoptThePositionOfTheSameLogUnderAnotherPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	write(t, path, evs("a", 3))
	saved := run(t, &File{Path: path}, rbac.Cursor{}).cursor
	write(t, path, evs("b", 2))

	link := filepath.Join(t.TempDir(), "mnt")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	moved := &File{Path: filepath.Join(link, "audit.log")}
	other := filepath.Join(t.TempDir(), "audit.log")
	write(t, other, evs("x", 4))
	elsewhere := run(t, &File{Path: other}, rbac.Cursor{}).cursor
	webhook := rbac.Cursor{Source: "webhook", Position: saved.Position}

	got, ok := moved.Adopt([]rbac.Cursor{webhook, elsewhere, saved})
	if !ok || got.Source != saved.Source || !bytes.Equal(got.Position, saved.Position) {
		t.Fatalf("adopted %+v, %v; want the position saved under %s", got, ok, saved.Source)
	}
	if r := run(t, moved, got); !slices.Equal(r.ids, ids("b", 2)) {
		t.Fatalf("resumed with %v", r.ids)
	}
	if _, ok := moved.Adopt([]rbac.Cursor{webhook, elsewhere}); ok {
		t.Fatal("adopted a position in another log")
	}
	if _, ok := (&File{Path: other}).Adopt([]rbac.Cursor{saved}); ok {
		t.Fatal("another log adopted this one's position")
	}
}

// A new file can get the inode of the one the position was saved in, once that
// is compressed or pruned.
func TestResumePastAFileWithTheSavedInode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pruned bool
		reused int // events in the backup that has the inode now
	}{
		{"compressed, shorter", false, 1}, {"compressed, longer", false, 20}, {"pruned, shorter", true, 1}, {"pruned, longer", true, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			f := &File{Path: path}
			write(t, path, evs("a", 5))
			first := run(t, f, rbac.Cursor{})
			write(t, path, evs("b", 2))
			rotate(t, path, "2026-12-14T09-10-00.000")
			read := filepath.Join(dir, "audit-2026-12-14T09-10-00.000.log")
			if gzipFile(t, read, false); tc.pruned {
				if err := os.Remove(read + ".gz"); err != nil {
					t.Fatal(err)
				}
			}
			// The older backup is compressed last, and gets the freed inode.
			older := filepath.Join(dir, "audit-2026-12-14T09-00-00.000.log")
			write(t, older, evs("old", tc.reused))
			gzipFile(t, older, false)
			write(t, path, evs("live", 2))
			var pos Position
			if err := json.Unmarshal(first.cursor.Position, &pos); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(older + ".gz")
			if err != nil {
				t.Fatal(err)
			}
			pos.Inode = inode("", fi)
			first.cursor.Position, _ = json.Marshal(pos)

			r := run(t, f, first.cursor)
			want, gaps := slices.Concat(ids("b", 2), ids("live", 2)), 0
			if tc.pruned {
				want, gaps = ids("live", 2), 1
			}
			if !slices.Equal(r.ids, want) || len(r.gaps) != gaps {
				t.Errorf("got %v gaps %v, want %v and %d", r.ids, r.gaps, want, gaps)
			}
		})
	}
}

// A plain file that cannot be read is an error, not a gap: the restart may
// read it.
func TestSavedFileThatCannotBeOpenedIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	f := &File{Path: path}
	write(t, path, evs("a", 2))
	first := run(t, f, rbac.Cursor{})
	rotate(t, path, "2026-12-14T09-00-00.000")
	if err := os.Chmod(filepath.Join(filepath.Dir(path), "audit-2026-12-14T09-00-00.000.log"), 0); err != nil {
		t.Fatal(err)
	}
	write(t, path, evs("live", 2))
	if err := f.Run(context.Background(), first.cursor, (&recorder{}).emit); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("got %v, want a permission error", err)
	}
}

// A node that loses power can leave a .gz backup empty or cut, with the plain
// file already gone. What it lost is a gap, and the files after it are read.
func TestUnreadableBackupIsAGap(t *testing.T) {
	for name, damage := range map[string]func([]byte) []byte{
		"empty": func([]byte) []byte { return nil },
		"cut":   func(b []byte) []byte { return b[:len(b)-12] },
		"zeros": func(b []byte) []byte { return make([]byte, len(b)) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			f := &File{Path: path}
			write(t, path, evs("a", 2))
			first := run(t, f, rbac.Cursor{})
			for i, stamp := range []string{"2026-12-14T09-00-00.000", "2026-12-14T09-10-00.000", "2026-12-14T09-20-00.000"} {
				write(t, path, evs(fmt.Sprintf("%c", 'b'+i), 2))
				rotate(t, path, stamp)
				gzipFile(t, filepath.Join(dir, "audit-"+stamp+".log"), false)
			}
			write(t, path, evs("live", 2))
			bad := filepath.Join(dir, "audit-2026-12-14T09-10-00.000.log.gz")
			data, err := os.ReadFile(bad)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bad, damage(data), 0o600); err != nil {
				t.Fatal(err)
			}
			r := run(t, f, first.cursor)
			got := slices.DeleteFunc(slices.Clone(r.ids), func(id string) bool { return strings.HasPrefix(id, "c") })
			if want := slices.Concat(ids("b", 2), ids("d", 2), ids("live", 2)); !slices.Equal(got, want) || len(r.gaps) != 1 || r.nils != 0 {
				t.Errorf("got %v, %d malformed, gaps %v, want %v and what is left of c", r.ids, r.nils, r.gaps, want)
			}
		})
	}
}

// The API server prunes and compresses backups at any time, also between a
// listing and the opening of a file it named.
func TestBackupGoneAfterItWasListed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	backup := filepath.Join(dir, "audit-2026-12-14T09-10-00.000.log")
	f := &File{Path: path}
	write(t, path, evs("a", 2))
	cur, err := f.open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.file.Close()
	rotate(t, path, "2026-12-14T09-00-00.000")
	write(t, path, evs("live", 2))
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = os.WriteFile(backup, nil, 0o600)
				_ = os.Remove(backup)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for range 5000 {
		next, err := f.next(cur)
		if err != nil {
			t.Fatal(err)
		}
		next.file.Close()
	}
}

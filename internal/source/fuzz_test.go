package source

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// A saved file cursor is read back from the database. Whatever it holds,
// resume never panics and returns a file positioned inside it. INODE in the
// input stands for the live file's inode, so the fuzzer reaches the paths
// that resume a known file.
func FuzzFileResume(f *testing.F) {
	content := []byte(evs("a", 3))
	firstLine := content[:bytes.IndexByte(content, '\n')+1]
	head := headHash(firstLine)
	for _, seed := range []string{
		`{"inode":INODE,"offset":0}`,
		`{"inode":INODE,"offset":` + strconv.Itoa(len(firstLine)) + `,"head":"` + head + `"}`,
		`{"inode":INODE,"offset":` + strconv.Itoa(len(content)) + `,"head":"` + head + `"}`,
		`{"inode":INODE,"offset":99999,"head":"` + head + `"}`,
		`{"inode":INODE,"offset":5,"head":"0000000000000000"}`,
		`{"inode":1,"offset":5}`,
		`{"inode":INODE,"offset":-1}`,
		`null`,
		`{`,
	} {
		f.Add([]byte(seed))
	}
	dir := f.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		f.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		f.Fatal(err)
	}
	ino := []byte(strconv.FormatUint(inode("", fi), 10))

	f.Fuzz(func(t *testing.T, position []byte) {
		position = bytes.ReplaceAll(position, []byte("INODE"), ino)
		src := &File{Path: path}
		cur, err := src.resume(rbac.Cursor{Source: src.ID(), Position: position})
		if err != nil {
			return
		}
		defer cur.file.Close()
		if cur.offset < 0 || cur.offset > int64(len(content)) {
			t.Fatalf("resumed at offset %d of a %d byte file from %q", cur.offset, len(content), position)
		}
	})
}

// A saved cloud cursor is read back from the database. Whatever it holds,
// resume never panics, and a cursor it accepts, once saved, saves the same
// bytes again.
func FuzzCloudResume(f *testing.F) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	ms := now.UnixMilli()
	valid := cloudCursor{V: cloudCursorVersion, Lateness: lateness, LateFrom: ms - time.Hour.Milliseconds(),
		Head: position{T: ms, IDs: []string{"a", "b"}}, Late: position{T: ms - time.Hour.Milliseconds()}}
	src := &Cloud{ID: "eks:demo", Lateness: lateness, Clock: func() time.Time { return now }}
	f.Add(src.cursor(&valid).Position, false)
	f.Add(src.cursor(&valid).Position, true)
	f.Add([]byte(`{"v":2}`), false)
	f.Add([]byte(`{"v":1,"lateness":{"settle":1,"late":2,"margin":0}}`), false)
	f.Add([]byte(`{"v":1,"quiet":{"next":5,"heard":{"":[1,2]}}}`), true)

	f.Fuzz(func(t *testing.T, saved []byte, reset bool) {
		s := &Cloud{ID: "eks:demo", Lateness: lateness, Reset: reset, Clock: func() time.Time { return now }}
		cur, err := s.resume(rbac.Cursor{Source: s.ID, Position: saved})
		if err != nil {
			return
		}
		if cur.V != cloudCursorVersion || cur.Lateness != lateness {
			t.Fatalf("resumed a cursor of version %d with %s", cur.V, cur.Lateness)
		}
		saved1 := s.cursor(cur)
		again, err := (&Cloud{ID: "eks:demo", Lateness: lateness, Clock: func() time.Time { return now }}).resume(saved1)
		if err != nil {
			t.Fatalf("a resumed cursor does not resume again: %v", err)
		}
		if saved2 := s.cursor(again); !bytes.Equal(saved1.Position, saved2.Position) {
			t.Fatalf("cursor changed on save: %s then %s", saved1.Position, saved2.Position)
		}
	})
}

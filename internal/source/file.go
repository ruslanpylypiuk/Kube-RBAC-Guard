//go:build unix

// Package source reads audit events from log backends.
package source

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// File tails an API server audit log file across rotation. The API server
// (lumberjack) rotates by renaming audit.log to audit-<timestamp>.log and
// creating a new audit.log, and with --audit-log-compress gzips that backup
// into audit-<timestamp>.log.gz and removes it. So the cursor records the
// file's inode, not its name, plus its head (see readHead), which detects
// inode reuse and finds the file again once compressed under a new inode.
type File struct {
	Path string
	// Follow keeps polling the live file after reaching its end.
	Follow bool
	// StartAtEnd starts at the end of the live file when there is no cursor.
	StartAtEnd   bool
	PollInterval time.Duration
	// Gap is told about any part of the log that could not be read.
	Gap func(msg string)
	// Logf, when set, is told which file is read from which offset.
	Logf func(format string, args ...any)
}

// Position is the file source's cursor payload. In a .gz backup, Offset
// counts decompressed bytes.
type Position struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Head   string `json:"head,omitempty"`
}

func (f *File) ID() string { return "file:" + f.Path }

// Adopt picks, from the cursors other sources saved, the one a file source
// saved in this log under another path, such as before the log's directory
// was mounted elsewhere. Without it, reading from the start would count
// every event that path read again. A log that two other paths read is not
// guessed at.
func (f *File) Adopt(others []rbac.Cursor) (rbac.Cursor, bool) {
	var mine, unknown []string
	var picked rbac.Cursor
	for _, c := range others {
		if !strings.HasPrefix(c.Source, "file:") || len(c.Position) == 0 {
			continue
		}
		var pos Position
		if json.Unmarshal(c.Position, &pos) != nil || pos.Offset < 0 {
			continue
		}
		cur, err := f.locate(pos)
		if err != nil || cur == nil {
			unknown = append(unknown, strings.TrimPrefix(c.Source, "file:"))
			continue
		}
		cur.file.Close()
		mine = append(mine, strings.TrimPrefix(c.Source, "file:"))
		picked = c
	}
	switch {
	case len(mine) == 1:
		f.logf("no position is saved for %s; resuming from the one saved for %s, which points into the same log", f.Path, mine[0])
		return picked, true
	case len(mine) > 1:
		f.logf("WARNING: positions saved for %s all point into %s, so none is taken; events read under those paths are counted again",
			strings.Join(mine, ", "), f.Path)
	case len(unknown) > 0:
		f.logf("WARNING: no position is saved for %s, and the ones saved for %s point into none of its files; if this is the same log "+
			"under a new path, the events read under the old one are counted again", f.Path, strings.Join(unknown, ", "))
	}
	return rbac.Cursor{}, false
}

type openFile struct {
	file *os.File
	// zr decompresses a .gz backup, from offset on; nil for a plain file.
	zr     io.Reader
	name   string
	inode  uint64
	offset int64
	head   string
}

type candidate struct {
	path  string
	inode uint64
	mod   time.Time
	gz    bool
}

var errStopped = errors.New("stopped")

// Run emits every complete line after from, in order. The cursor passed with
// an event is the position right after it. A nil event marks a line that is
// not valid JSON. Run returns nil when ctx is cancelled.
func (f *File) Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error {
	cur, err := f.resume(from)
	if err != nil {
		return err
	}
	f.logf("reading %s from offset %d", cur.name, cur.offset)
	defer func() { cur.file.Close() }()
	poll := f.PollInterval
	if poll <= 0 {
		poll = time.Second
	}

	for {
		if err := f.drain(ctx, cur, emit); err != nil {
			if errors.Is(err, errStopped) {
				return nil
			}
			return err
		}
		next, err := f.next(cur)
		if err != nil {
			return err
		}
		if next != nil {
			// Rotated: the writer closed this file before renaming it, so one
			// more drain reads anything written since the last one.
			if err := f.drain(ctx, cur, emit); err != nil {
				if errors.Is(err, errStopped) {
					next.file.Close()
					return nil
				}
				next.file.Close()
				return err
			}
			if fi, err := cur.file.Stat(); err == nil && cur.zr == nil && fi.Size() > cur.offset {
				// A rotated file never grows again: its unterminated last line is lost.
				cur.offset = fi.Size()
				if err := emit(nil, f.cursor(cur)); err != nil {
					next.file.Close()
					return err
				}
			}
			cur.file.Close()
			cur = next
			f.logf("log rotated, reading %s from offset %d", cur.name, cur.offset)
			continue
		}
		if !f.Follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
		// Before the next drain, which would read new content from the old offset.
		if f.truncated(cur) {
			f.gap(fmt.Sprintf("%s was truncated or replaced in place after offset %d; lines written before that were not read", cur.name, cur.offset))
			cur.offset, cur.head = 0, ""
		}
	}
}

// truncated detects copy-and-truncate rotation: the file shrank below the
// offset, or its first line changed.
func (f *File) truncated(cur *openFile) bool {
	if cur.zr != nil {
		return false // a .gz backup is written once
	}
	fi, err := cur.file.Stat()
	if err != nil {
		return false
	}
	if fi.Size() < cur.offset {
		return true
	}
	return cur.head != "" && readHead(cur) != cur.head
}

func (f *File) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

func (f *File) gap(msg string) {
	if f.Gap != nil {
		f.Gap(msg)
	}
}

// drain reads complete lines from the current offset to the end of the file.
// A trailing partial line stays unread until the writer finishes it; in a .gz
// backup, which is written once, it counts as malformed.
func (f *File) drain(ctx context.Context, cur *openFile, emit func(*auditv1.Event, rbac.Cursor) error) error {
	src := io.Reader(cur.file)
	if cur.zr != nil {
		src = cur.zr
	} else if _, err := cur.file.Seek(cur.offset, io.SeekStart); err != nil {
		return err
	}
	fills := &countingReader{r: src}
	r := bufio.NewReaderSize(fills, 1<<20)
	for {
		if ctx.Err() != nil {
			return errStopped
		}
		before := fills.n
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if cur.zr == nil || len(line) == 0 {
				return nil
			}
			// A backup never grows: its unterminated last line is lost.
			cur.offset += int64(len(line))
			return emit(nil, f.cursor(cur))
		}
		if err != nil && cur.zr != nil {
			// Written once, it will not get better: read on after it.
			f.gap(fmt.Sprintf("%s cannot be read after offset %d (%v); the rest of its lines were not read", cur.name, cur.offset, err))
			cur.zr = failed{io.EOF}
			return nil
		}
		if err != nil {
			return err
		}
		// A rewrite in place between the check before this drain and a read
		// puts new content under the old offset. Bytes read before a check
		// that finds the same head are the old file's, so check after each
		// read and before emitting what it returned.
		if fills.n != before && f.truncated(cur) {
			f.gap(fmt.Sprintf("%s was truncated or replaced in place after offset %d; lines written before that were not read", cur.name, cur.offset))
			cur.offset, cur.head = 0, ""
			if _, err := cur.file.Seek(0, io.SeekStart); err != nil {
				return err
			}
			r.Reset(fills)
			continue
		}
		if cur.offset == 0 {
			cur.head = readHead(cur)
		}
		cur.offset += int64(len(line))
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var ev *auditv1.Event
		decoded := &auditv1.Event{}
		if json.Unmarshal(trimmed, decoded) == nil {
			ev = decoded
		}
		if err := emit(ev, f.cursor(cur)); err != nil {
			return err
		}
	}
}

func (f *File) cursor(cur *openFile) rbac.Cursor {
	pos, _ := json.Marshal(Position{Inode: cur.inode, Offset: cur.offset, Head: cur.head})
	return rbac.Cursor{Source: f.ID(), Position: pos}
}

func headHash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:8])
}

// candidates lists rotated backups oldest first, then the live file.
// lumberjack removes a backup only once its .gz is complete, so while both
// exist the plain one is listed.
func (f *File) candidates() ([]candidate, error) {
	dir := filepath.Dir(f.Path)
	base := filepath.Base(f.Path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		stem := strings.TrimSuffix(n, ".gz")
		if stem != base && strings.HasPrefix(stem, prefix) && strings.HasSuffix(stem, ext) && e.Type().IsRegular() {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	names = append(names, base)
	var out []candidate
	for _, n := range names {
		p := filepath.Join(dir, n)
		if len(out) > 0 && out[len(out)-1].path+".gz" == p {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		out = append(out, candidate{path: p, inode: inode(fi), mod: fi.ModTime(), gz: strings.HasSuffix(n, ".gz")})
	}
	return out, nil
}

func (f *File) open(path string, offset int64) (*openFile, error) {
	file, err := os.Open(path) //nolint:gosec // G304: the --audit-log flag or a rotated file listed from its directory
	if err != nil {
		return nil, err
	}
	fi, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	of := &openFile{file: file, name: filepath.Base(path), inode: inode(fi), offset: offset}
	if strings.HasSuffix(path, ".gz") {
		of.zr = gunzip(file)
		// A backup that breaks off before offset says so when it is read.
		_, _ = io.CopyN(io.Discard, of.zr, offset)
	}
	if offset > 0 {
		of.head = readHead(of)
	}
	return of, nil
}

// gunzip decompresses file from its start. What it cannot read, an empty file
// included, is an error of the first Read.
func gunzip(file *os.File) io.Reader {
	zr, err := gzip.NewReader(io.NewSectionReader(file, 0, math.MaxInt64))
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return failed{err}
	}
	return zr
}

// failed is a reader that only fails.
type failed struct{ err error }

func (r failed) Read([]byte) (int, error) { return 0, r.err }

// headSize caps the part of a file's first line that identifies the file.
const headSize = 1 << 20

// readHead identifies a file by its first line, or the first headSize bytes
// of a longer one, decompressed for a .gz backup. It is "" until that much is
// written.
func readHead(of *openFile) string {
	var r io.Reader = io.NewSectionReader(of.file, 0, headSize)
	if of.zr != nil {
		r = io.LimitReader(gunzip(of.file), headSize)
	}
	line, err := bufio.NewReader(r).ReadBytes('\n')
	if err != nil && len(line) < headSize {
		return ""
	}
	return headHash(line)
}

func (f *File) headOf(path string) string {
	of, err := f.open(path, 0)
	if err != nil {
		return ""
	}
	defer of.file.Close()
	return readHead(of)
}

// resume opens the file the cursor points into. A cursor whose file is gone
// is reported as a gap and reading restarts at the beginning of the live file.
// Without a cursor, reading starts at the end of the live file, or with the
// oldest rotated backup.
func (f *File) resume(from rbac.Cursor) (*openFile, error) {
	if len(from.Position) == 0 {
		if f.StartAtEnd {
			cur, err := f.open(f.Path, 0)
			if err != nil {
				return nil, err
			}
			cur.offset = lastLineEnd(cur.file)
			if cur.offset > 0 {
				cur.head = readHead(cur)
			}
			return cur, nil
		}
		cands, err := f.candidates()
		if err != nil {
			return nil, err
		}
		if len(cands) < 2 {
			return f.open(f.Path, 0)
		}
		f.logf("no saved position: reading the %d rotated backups of %s, oldest first, before it", len(cands)-1, filepath.Base(f.Path))
		return f.open(cands[0].path, 0)
	}
	var pos Position
	if err := json.Unmarshal(from.Position, &pos); err != nil {
		return nil, fmt.Errorf("decode file cursor: %w", err)
	}
	if pos.Offset < 0 {
		return nil, fmt.Errorf("decode file cursor: negative offset %d", pos.Offset)
	}
	cur, err := f.locate(pos)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		f.gap(fmt.Sprintf("the file at the saved position (inode %d) is gone; events between it and the live %s may be missing", pos.Inode, filepath.Base(f.Path)))
		return f.open(f.Path, 0)
	}
	if fi, err := cur.file.Stat(); err == nil && cur.zr == nil && fi.Size() < pos.Offset {
		f.gap(fmt.Sprintf("%s is shorter than the saved offset %d; it was truncated and is read again from the start", cur.name, pos.Offset))
		cur.offset, cur.head = 0, ""
	}
	return cur, nil
}

// locate opens the file pos was saved in at its offset, or returns nil when
// none of this log's files is that file.
func (f *File) locate(pos Position) (*openFile, error) {
	cands, err := f.candidates()
	if err != nil {
		return nil, err
	}
	for _, c := range cands {
		// Compressed, the saved file is a .gz backup under another inode. Its
		// head is read first, as open decompresses all that is before the offset.
		if c.inode != pos.Inode && (!c.gz || pos.Head == "") || c.gz && pos.Head != "" && f.headOf(c.path) != pos.Head {
			continue
		}
		cur, err := f.open(c.path, pos.Offset)
		if errors.Is(err, fs.ErrNotExist) {
			return f.locate(pos) // compressed or pruned since it was listed
		}
		if err != nil {
			return nil, err
		}
		if pos.Head == "" || cur.head == pos.Head {
			return cur, nil
		}
		cur.file.Close() // a file written since has the inode it had
	}
	return nil, nil
}

// next returns the file to read after cur, or nil while cur is the live file.
func (f *File) next(cur *openFile) (*openFile, error) {
	cands, err := f.candidates()
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, nil // the live file is missing for a moment during rotation
	}
	live := cands[len(cands)-1]
	if live.path != f.Path {
		return nil, nil
	}
	if live.inode == cur.inode {
		return nil, nil
	}
	idx := slices.IndexFunc(cands, func(c candidate) bool { return c.inode == cur.inode })
	if idx < 0 {
		idx = f.place(cands, cur)
	}
	next, err := f.open(cands[idx+1].path, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return f.next(cur) // compressed or pruned since it was listed
	}
	return next, err
}

// place returns the index in cands that cur, compressed or deleted since we
// opened it, would have: that of its .gz backup, or else the one before the
// first file rotated after it. We still read cur to its end through the open
// descriptor.
func (f *File) place(cands []candidate, cur *openFile) int {
	if head := readHead(cur); head != "" {
		if i := slices.IndexFunc(cands, func(c candidate) bool { return c.gz && f.headOf(c.path) == head }); i >= 0 {
			return i
		}
	}
	// A backup's name orders it. The live file it was has only its mtime.
	stem := strings.TrimSuffix(cur.name, ".gz")
	after := func(c candidate) bool { return strings.TrimSuffix(filepath.Base(c.path), ".gz") > stem }
	if cur.name == filepath.Base(f.Path) {
		var curMod time.Time
		if fi, err := cur.file.Stat(); err == nil {
			curMod = fi.ModTime()
		}
		after = func(c candidate) bool { return !c.mod.Before(curMod) }
	}
	if i := slices.IndexFunc(cands, after); i >= 0 {
		return i - 1
	}
	return len(cands) - 2
}

func lastLineEnd(file *os.File) int64 {
	fi, err := file.Stat()
	if err != nil || fi.Size() == 0 {
		return 0
	}
	size := fi.Size()
	buf := make([]byte, 64*1024)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		n, err := file.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return start + int64(i) + 1
		}
		end = start
	}
	return 0
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// countingReader counts the reads that returned bytes.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n++
	}
	return n, err
}

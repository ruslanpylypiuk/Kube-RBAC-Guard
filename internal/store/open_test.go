package store

import (
	"bufio"
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

// openHelperEnv makes a run of this test binary open kbg.db in its working
// directory, as a process of its own, instead of running the tests.
const openHelperEnv = "KRG_TEST_OPEN_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(openHelperEnv) != "" {
		os.Exit(openHelper())
	}
	os.Exit(m.Run())
}

// openHelper says it is ready, reads the instant to open the database at,
// and opens it then, as a collector does at its start.
func openHelper() int {
	fmt.Println("ready")
	var at int64
	if _, err := fmt.Scan(&at); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	t := time.Unix(0, at)
	time.Sleep(time.Until(t) - time.Millisecond)
	for time.Now().Before(t) {
	}
	s, err := Open("kbg.db")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := s.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// Two collectors started together on a new database both run, and the
// database they leave has the whole schema.
func TestOpenSimultaneousStart(t *testing.T) {
	const rounds = 60
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := schemaOf(t, func() string {
		path := filepath.Join(t.TempDir(), "kbg.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		return path
	}())

	lost := 0
	for round := range rounds {
		dir := t.TempDir()
		var procs [2]*exec.Cmd
		var stdin [2]io.WriteCloser
		var stdout [2]io.Reader
		var stderr [2]bytes.Buffer
		for i := range procs {
			cmd := exec.Command(bin)
			cmd.Dir = dir
			// A race build otherwise sleeps a second before it exits.
			cmd.Env = append(os.Environ(), openHelperEnv+"=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
			if stdin[i], err = cmd.StdinPipe(); err != nil {
				t.Fatal(err)
			}
			if stdout[i], err = cmd.StdoutPipe(); err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = &stderr[i]
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			procs[i] = cmd
		}
		for _, out := range stdout {
			if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
				t.Fatalf("round %d: helper said %q: %v", round, line, err)
			}
		}
		at := strconv.FormatInt(time.Now().Add(20*time.Millisecond).UnixNano(), 10) + "\n"
		for _, in := range stdin {
			if _, err := io.WriteString(in, at); err != nil {
				t.Fatal(err)
			}
			in.Close()
		}
		failed := false
		for i, cmd := range procs {
			if err := cmd.Wait(); err != nil {
				failed = true
				t.Logf("round %d: %v: %s", round, err, stderr[i].String())
			}
		}
		if failed {
			lost++
			continue
		}
		if got := schemaOf(t, filepath.Join(dir, "kbg.db")); !reflect.DeepEqual(got, want) {
			t.Errorf("round %d: schema\n got %v\nwant %v", round, got, want)
		}
	}
	if lost > 0 {
		t.Errorf("%d of %d rounds lost a process", lost, rounds)
	}
}

// schemaOf lists the columns of every table of the database at path.
func schemaOf(t *testing.T, path string) map[string][]string {
	t.Helper()
	db, err := sql.Open("sqlite", uri(path, "mode=ro"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table' ORDER BY m.name, p.cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], column)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// An Open that finds the database locked for longer than the store waits
// fails with the busy error, so a retry has an end.
func TestOpenLockedPastTheWaitFails(t *testing.T) {
	defer func(d time.Duration) { busyTimeout = d }(busyTimeout)
	busyTimeout = 50 * time.Millisecond
	path := filepath.Join(t.TempDir(), "kbg.db")
	other, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), `BEGIN EXCLUSIVE; CREATE TABLE held (x)`); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err == nil {
		s.Close()
		t.Fatal("Open succeeded while another connection holds an exclusive lock")
	}
	if !busy(err) {
		t.Fatalf("Open: %v, want the busy error", err)
	}
}

// BenchmarkOpen reports the median time of one Open of an existing
// database, as a collector restart does it. Run it with -benchtime=200x.
func BenchmarkOpen(b *testing.B) {
	path := filepath.Join(b.TempDir(), "kbg.db")
	s, err := Open(path)
	if err != nil {
		b.Fatal(err)
	}
	s.Close()
	var took []time.Duration
	for b.Loop() {
		start := time.Now()
		s, err := Open(path)
		took = append(took, time.Since(start))
		if err != nil {
			b.Fatal(err)
		}
		s.Close()
	}
	slices.Sort(took)
	b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
}

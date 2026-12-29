package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// late is the birth of one ServiceAccount.
var late = []rbac.Birth{{Namespace: "demo", Name: "late", At: t0}}

func bornOn(t *testing.T, target string) int {
	t.Helper()
	r, err := OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	births, err := r.Births(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return len(births)
}

// Births that find the database locked for longer than the store waits are
// for the collector to store again, as a flush is.
func TestBirthsLockedPastTheWaitAreTemporary(t *testing.T) {
	defer func(d time.Duration) { busyTimeout = d }(busyTimeout)
	busyTimeout = 50 * time.Millisecond
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordBirths(ctx, "kind", "uid-a", late); !temporaryOf(err) || NeedsGrant(err) {
		t.Errorf("births while another connection holds the lock: %v, want a temporary error", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordBirths(ctx, "kind", "uid-a", late); err != nil || bornOn(t, path) != 1 {
		t.Errorf("births once the lock is free: %v", err)
	}
}

// Births whose connection ends are stored on a new one, also when only the
// answer to the COMMIT was lost. When that one ends too they are for the
// collector to store again.
func TestPostgresConnectionEndsWhileBirthsAreStored(t *testing.T) {
	for _, c := range []struct {
		at  string
		how cut
	}{{"INSERT INTO births", before}, {"INSERT INTO births", answerLost}, {"COMMIT", before}, {"COMMIT", answerLost}} {
		for _, most := range []int{1, 2} {
			p, target := newProxy(t, pgTarget(t))
			s := openPG(t, target)
			cuts := 0
			p.set(func(sql string) cut {
				if strings.HasPrefix(sql, c.at) && cuts < most {
					cuts++
					return c.how
				}
				return pass
			})
			err := s.RecordBirths(context.Background(), "kind", "uid-a", late)
			p.set(nil)
			if cuts != most || (err != nil) != (most == 2) || err != nil && !temporaryOf(err) {
				t.Errorf("%s (%d) cut %d times: %v, want an error after two alone, and a temporary one", c.at, c.how, cuts, err)
			}
			want := 0
			if err == nil || c.at == "COMMIT" && c.how == answerLost {
				want = 1
			}
			if got := bornOn(t, target); got != want {
				t.Errorf("%s (%d) cut %d times: %d births, want %d", c.at, c.how, cuts, got, want)
			}
		}
	}
}

// A table another session holds costs the collector busyTimeout and nothing
// else: the births are for the next flush.
func TestPostgresBirthsLockedPastTheWait(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	defer func(d time.Duration) { busyTimeout = d }(busyTimeout)
	busyTimeout = 300 * time.Millisecond
	tx, err := adminDB(t).Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE ` + schemaName(t, target) + `.births IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := s.RecordBirths(context.Background(), "kind", "uid-a", late); !temporaryOf(err) || time.Since(began) > 5*time.Second {
		t.Errorf("births under a lock: %v after %v, want a temporary error after about %v", err, time.Since(began), busyTimeout)
	}
	tx.Rollback()
	if err := s.RecordBirths(context.Background(), "kind", "uid-a", late); err != nil || bornOn(t, target) != 1 {
		t.Errorf("births after the lock: %v", err)
	}
}

// Births cost a flush five statements, and nothing when there are none.
func TestPostgresStatementsPerBirths(t *testing.T) {
	p, target := newProxy(t, pgTarget(t))
	s := openPG(t, target)
	if err := pgFlush(s, 1, 2); err != nil {
		t.Fatal(err)
	}
	if n := p.statementsOf(t, func() error { return s.RecordBirths(context.Background(), "kind", "uid-a", late) }); n != 5 {
		t.Errorf("%d statements, want 5: BEGIN, SET LOCAL lock_timeout, the lock with the window read, the births, COMMIT", n)
	}
}

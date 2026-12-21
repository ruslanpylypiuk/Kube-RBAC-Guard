package store_test

import (
	"path/filepath"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

func newSQLite(tb testing.TB) string { return filepath.Join(tb.TempDir(), "kbg.db") }

// each runs a suite test against SQLite, and against Postgres when
// KRG_TEST_POSTGRES names a server.
func each(t *testing.T, test func(*testing.T, storetest.NewDB)) {
	t.Run("sqlite", func(t *testing.T) { test(t, newSQLite) })
	t.Run("postgres", func(t *testing.T) { test(t, storetest.Postgres) })
}

func TestFlushMergesUsageWindowAndCursor(t *testing.T) {
	each(t, storetest.FlushMergesUsageWindowAndCursor)
}
func TestFlushIsOneTransaction(t *testing.T) { each(t, storetest.FlushIsOneTransaction) }
func TestFlushKeepsTheGroupsOfEveryRequest(t *testing.T) {
	each(t, storetest.FlushKeepsTheGroupsOfEveryRequest)
}
func TestFlushOfAKeyTwice(t *testing.T)           { each(t, storetest.FlushOfAKeyTwice) }
func TestWindowIsTheStoredWindow(t *testing.T)    { each(t, storetest.WindowIsTheStoredWindow) }
func TestFlushStoresAGapOnce(t *testing.T)        { each(t, storetest.FlushStoresAGapOnce) }
func TestUsageReadsOneFlush(t *testing.T)         { each(t, storetest.UsageReadsOneFlush) }
func TestFlushRefusesAnotherCluster(t *testing.T) { each(t, storetest.FlushRefusesAnotherCluster) }
func TestFirstFlushWithAnIdentityClaims(t *testing.T) {
	each(t, storetest.FirstFlushWithAnIdentityClaims)
}
func TestFirstFlushesOfTwoClusters(t *testing.T) { each(t, storetest.FirstFlushesOfTwoClusters) }
func TestExceptionsRoundTrip(t *testing.T)       { each(t, storetest.ExceptionsRoundTrip) }
func TestMergeWindowKeepsQuietGapsApart(t *testing.T) {
	each(t, storetest.MergeWindowKeepsQuietGapsApart)
}
func TestConcurrentFlushesLoseNothing(t *testing.T) { each(t, storetest.ConcurrentFlushesLoseNothing) }
func TestFirstFlushesOfOneClusterRace(t *testing.T) { each(t, storetest.FirstFlushesOfOneClusterRace) }

// Random flush sequences give the same rows, in the same order, on SQLite
// and on Postgres.
func TestStoresAgree(t *testing.T) { storetest.StoresAgree(t, newSQLite, storetest.Postgres) }

func BenchmarkFlush(b *testing.B) {
	b.Run("sqlite", func(b *testing.B) { storetest.BenchmarkFlush(b, newSQLite) })
	b.Run("postgres", func(b *testing.B) { storetest.BenchmarkFlush(b, storetest.Postgres) })
}

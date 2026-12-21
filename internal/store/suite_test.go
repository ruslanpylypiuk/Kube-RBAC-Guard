package store_test

import (
	"path/filepath"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

func newSQLite(tb testing.TB) string { return filepath.Join(tb.TempDir(), "kbg.db") }

func TestFlushMergesUsageWindowAndCursor(t *testing.T) {
	storetest.FlushMergesUsageWindowAndCursor(t, newSQLite)
}
func TestFlushIsOneTransaction(t *testing.T) { storetest.FlushIsOneTransaction(t, newSQLite) }
func TestFlushKeepsTheGroupsOfEveryRequest(t *testing.T) {
	storetest.FlushKeepsTheGroupsOfEveryRequest(t, newSQLite)
}
func TestFlushOfAKeyTwice(t *testing.T)           { storetest.FlushOfAKeyTwice(t, newSQLite) }
func TestWindowIsTheStoredWindow(t *testing.T)    { storetest.WindowIsTheStoredWindow(t, newSQLite) }
func TestFlushStoresAGapOnce(t *testing.T)        { storetest.FlushStoresAGapOnce(t, newSQLite) }
func TestUsageReadsOneFlush(t *testing.T)         { storetest.UsageReadsOneFlush(t, newSQLite) }
func TestFlushRefusesAnotherCluster(t *testing.T) { storetest.FlushRefusesAnotherCluster(t, newSQLite) }
func TestFirstFlushWithAnIdentityClaims(t *testing.T) {
	storetest.FirstFlushWithAnIdentityClaims(t, newSQLite)
}
func TestFirstFlushesOfTwoClusters(t *testing.T) { storetest.FirstFlushesOfTwoClusters(t, newSQLite) }
func TestExceptionsRoundTrip(t *testing.T)       { storetest.ExceptionsRoundTrip(t, newSQLite) }
func TestMergeWindowKeepsQuietGapsApart(t *testing.T) {
	storetest.MergeWindowKeepsQuietGapsApart(t, newSQLite)
}

func BenchmarkFlush(b *testing.B) { storetest.BenchmarkFlush(b, newSQLite) }

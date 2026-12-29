package store_test

import (
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

var newSQLite = storetest.SQLite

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
func TestUsageAfterReadsRBACFirst(t *testing.T)   { each(t, storetest.UsageAfterReadsRBACFirst) }
func TestFlushRefusesAnotherCluster(t *testing.T) { each(t, storetest.FlushRefusesAnotherCluster) }
func TestFirstFlushWithAnIdentityClaims(t *testing.T) {
	each(t, storetest.FirstFlushWithAnIdentityClaims)
}
func TestFirstFlushesOfTwoClusters(t *testing.T) { each(t, storetest.FirstFlushesOfTwoClusters) }
func TestExceptionsRoundTrip(t *testing.T)       { each(t, storetest.ExceptionsRoundTrip) }
func TestExceptionsPutTogether(t *testing.T)     { each(t, storetest.ExceptionsPutTogether) }
func TestExceptionsDeletedTogether(t *testing.T) { each(t, storetest.ExceptionsDeletedTogether) }
func TestMergeWindowKeepsQuietGapsApart(t *testing.T) {
	each(t, storetest.MergeWindowKeepsQuietGapsApart)
}
func TestConcurrentFlushesLoseNothing(t *testing.T) { each(t, storetest.ConcurrentFlushesLoseNothing) }
func TestFirstFlushesOfOneClusterRace(t *testing.T) { each(t, storetest.FirstFlushesOfOneClusterRace) }

// eachPair runs a copy test from each store to each store.
func eachPair(t *testing.T, test func(t *testing.T, from, to storetest.NewDB)) {
	stores := []struct {
		name  string
		newDB storetest.NewDB
	}{{"sqlite", newSQLite}, {"postgres", storetest.Postgres}}
	for _, from := range stores {
		for _, to := range stores {
			t.Run(from.name+"-to-"+to.name, func(t *testing.T) { test(t, from.newDB, to.newDB) })
		}
	}
}

func TestCopyKeepsEverything(t *testing.T) { eachPair(t, storetest.CopyKeepsEverything) }
func TestCopyRefusesATargetThatHoldsTheCluster(t *testing.T) {
	eachPair(t, storetest.CopyRefusesATargetThatHoldsTheCluster)
}
func TestCopyThatFailsWritesNothing(t *testing.T) { eachPair(t, storetest.CopyThatFailsWritesNothing) }
func TestCopiedHistoryGoesOn(t *testing.T)        { eachPair(t, storetest.CopiedHistoryGoesOn) }
func TestExportReadsOneMoment(t *testing.T)       { each(t, storetest.ExportReadsOneMoment) }
func TestCopyMakesKeysText(t *testing.T)          { each(t, storetest.CopyMakesKeysText) }
func TestCopyLeavesTheSnapshotBehind(t *testing.T) {
	eachPair(t, storetest.CopyLeavesTheSnapshotBehind)
}

func TestClusterInfosTellBothAges(t *testing.T) { each(t, storetest.ClusterInfosTellBothAges) }

func TestSnapshotRoundTrips(t *testing.T) { each(t, storetest.SnapshotRoundTrips) }
func TestUnchangedSnapshotMovesItsCheck(t *testing.T) {
	each(t, storetest.UnchangedSnapshotMovesItsCheck)
}
func TestLaterCheckWins(t *testing.T) { each(t, storetest.LaterCheckWins) }
func TestConcurrentSnapshotsKeepTheLatest(t *testing.T) {
	each(t, storetest.ConcurrentSnapshotsKeepTheLatest)
}
func TestSnapshotAgeCountsFromTheRead(t *testing.T) {
	each(t, storetest.SnapshotAgeCountsFromTheRead)
}
func TestMisdatedSnapshotIsReplaced(t *testing.T) { each(t, storetest.MisdatedSnapshotIsReplaced) }
func TestSnapshotOfAnotherClusterIsRefused(t *testing.T) {
	each(t, storetest.SnapshotOfAnotherClusterIsRefused)
}

func TestHistoryRoundTrips(t *testing.T)         { each(t, storetest.HistoryRoundTrips) }
func TestHistoryFollowsTheReads(t *testing.T)    { each(t, storetest.HistoryFollowsTheReads) }
func TestEarlierReadChangesNothing(t *testing.T) { each(t, storetest.EarlierReadChangesNothing) }
func TestReadEqualToTheCollectorsOwnLastIsFolded(t *testing.T) {
	each(t, storetest.ReadEqualToTheCollectorsOwnLastIsFolded)
}
func TestWritersFoldInOrder(t *testing.T) { each(t, storetest.WritersFoldInOrder) }
func TestHistoryOfAnotherClusterIsRefused(t *testing.T) {
	each(t, storetest.HistoryOfAnotherClusterIsRefused)
}
func TestMisdatedHistoryIsNotFrozen(t *testing.T) { each(t, storetest.MisdatedHistoryIsNotFrozen) }
func TestLabelAloneIsAFold(t *testing.T)          { each(t, storetest.LabelAloneIsAFold) }
func TestUsageAfterDatesTheRBAC(t *testing.T)     { each(t, storetest.UsageAfterDatesTheRBAC) }

func TestBirthsRoundTrip(t *testing.T)        { each(t, storetest.BirthsRoundTrip) }
func TestBirthsKeepTheLatest(t *testing.T)    { each(t, storetest.BirthsKeepTheLatest) }
func TestUsageAfterHasTheBirths(t *testing.T) { each(t, storetest.UsageAfterHasTheBirths) }
func TestBirthsOfAnotherClusterAreRefused(t *testing.T) {
	each(t, storetest.BirthsOfAnotherClusterAreRefused)
}
func TestDatabaseWithoutBirths(t *testing.T) { each(t, storetest.DatabaseWithoutBirths) }

// The flush keeps its promises beside another collector of the cluster that
// writes the history in a loop.
func TestFlushesWhileAnotherCollectorFolds(t *testing.T) {
	for name, test := range map[string]func(*testing.T, storetest.NewDB){
		"FlushIsOneTransaction":        storetest.FlushIsOneTransaction,
		"ConcurrentFlushesLoseNothing": storetest.ConcurrentFlushesLoseNothing,
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, newDB storetest.NewDB) { test(t, storetest.WhileFolding(newDB)) })
		})
	}
}

// Random flush sequences give the same rows, in the same order, on SQLite
// and on Postgres.
func TestStoresAgree(t *testing.T) { storetest.StoresAgree(t, newSQLite, storetest.Postgres) }

func BenchmarkFlush(b *testing.B) {
	b.Run("sqlite", func(b *testing.B) { storetest.BenchmarkFlush(b, newSQLite) })
	b.Run("postgres", func(b *testing.B) { storetest.BenchmarkFlush(b, storetest.Postgres) })
}

func BenchmarkFlushWhileAnotherCollectorFolds(b *testing.B) {
	b.Run("sqlite", func(b *testing.B) { storetest.BenchmarkFlush(b, storetest.WhileFoldingALargeCluster(newSQLite)) })
	b.Run("postgres", func(b *testing.B) {
		storetest.BenchmarkFlush(b, storetest.WhileFoldingALargeCluster(storetest.Postgres))
	})
}

func BenchmarkBirths(b *testing.B) {
	b.Run("sqlite", func(b *testing.B) { storetest.BenchmarkBirths(b, newSQLite) })
	b.Run("postgres", func(b *testing.B) { storetest.BenchmarkBirths(b, storetest.Postgres) })
}

func BenchmarkHistory(b *testing.B) {
	b.Run("sqlite", func(b *testing.B) { storetest.BenchmarkHistory(b, newSQLite) })
	b.Run("postgres", func(b *testing.B) { storetest.BenchmarkHistory(b, storetest.Postgres) })
}

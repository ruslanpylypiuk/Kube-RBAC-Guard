package store

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// BenchmarkFlush reports the median time of one flush of 400 and of 5,000
// keys into a database that holds 20,000 rows, every key one it holds. Run
// it with -benchtime=30x.
func BenchmarkFlush(b *testing.B) {
	const stored = 20000
	keys := make([]rbac.Usage, stored)
	for i := range keys {
		keys[i] = rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind",
			Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: fmt.Sprintf("ns-%d", i%20), Name: fmt.Sprintf("sa-%d", i%50)},
			Verb:    []string{"get", "list", "watch", "update"}[i%4], Resource: fmt.Sprintf("res-%d", i), Namespace: fmt.Sprintf("ns-%d", i%20)},
			Count: 1, FirstSeen: t0, LastSeen: t0, Groups: []string{"system:serviceaccounts", "system:authenticated"}}
	}
	window := func(at time.Time) rbac.Window {
		return rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: at, End: at, EventsSeen: 1, EventsCounted: 1, Sources: []string{"file:/a"}}
	}
	for _, n := range []int{400, 5000} {
		b.Run(fmt.Sprintf("keys=%d", n), func(b *testing.B) {
			ctx := context.Background()
			s, err := openSQLite(filepath.Join(b.TempDir(), "kbg.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			for chunk := range slices.Chunk(keys, 5000) {
				if err := s.Flush(ctx, chunk, window(t0), rbac.Cursor{Source: "file:/a"}); err != nil {
					b.Fatal(err)
				}
			}
			var took []time.Duration
			for i := 0; b.Loop(); i++ {
				at := t0.Add(time.Duration(i) * time.Second)
				delta := slices.Clone(keys[(i*n)%stored:][:n])
				for j := range delta {
					delta[j].FirstSeen, delta[j].LastSeen = at, at
				}
				start := time.Now()
				err := s.Flush(ctx, delta, window(at), rbac.Cursor{Source: "file:/a", Position: []byte(fmt.Sprint(i))})
				took = append(took, time.Since(start))
				if err != nil {
					b.Fatal(err)
				}
			}
			slices.Sort(took)
			b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
		})
	}
}

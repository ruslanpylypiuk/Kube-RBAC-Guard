package doctor

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// CgroupMemory is where a container finds its memory limit.
const CgroupMemory = "/sys/fs/cgroup/memory.max"

// Pod checks the values of the chart that the container this runs in shows, and
// that the chart cannot refuse. memory is the file with the container's limit.
func Pod(cluster, target, memory string) []Check {
	const chart = "chart values"
	var checks []Check
	if cluster == "default" && store.IsPostgres(target) {
		checks = append(checks, warn(chart, `cluster is "default" in a database that several clusters can share`,
			"Give each cluster a name of its own, or a second one with this name is refused."))
	}
	limit := int64(math.MaxInt64)
	if b, err := os.ReadFile(memory); err == nil { //nolint:gosec // G304: a constant, or a test's file
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			limit = n
		}
	}
	if goLimit := debug.SetMemoryLimit(-1); limit < math.MaxInt64 && goLimit >= limit {
		is := fmt.Sprintf("goMemLimit is %d MiB", goLimit>>20)
		if goLimit == math.MaxInt64 {
			is = "goMemLimit is not set"
		}
		checks = append(checks, warn(chart, fmt.Sprintf("%s and resources.limits.memory %d MiB, so the kernel may stop the container before it frees memory", is, limit>>20),
			"Set goMemLimit to about 80% of the container's limit."))
	}
	if len(checks) == 0 {
		checks = append(checks, pass(chart, "cluster and memory limits fit"))
	}
	return checks
}

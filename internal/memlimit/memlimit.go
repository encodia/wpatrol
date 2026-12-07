// Package memlimit tells the Go runtime about the memory limit of the
// cgroup the process runs in (MemoryHigh= and MemoryMax= of the systemd unit).
//
// Go does not read that limit by itself: without it the heap can grow to
// about twice the live data before the garbage collector runs, and the
// kernel kills the process when it crosses the limit. With a soft limit set
// the collector runs earlier instead.
package memlimit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// Apply sets the soft memory limit to 75% of the cgroup limit, unless
// GOMEMLIMIT is set or there is no limit. It returns the limit set (0 when
// none).
func Apply() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	limit := cgroupLimit("/proc/self/cgroup", "/sys/fs/cgroup")
	if limit <= 0 {
		return 0
	}
	soft := limit / 4 * 3
	debug.SetMemoryLimit(soft)
	return soft
}

// cgroupLimit reads the memory limit of the process's cgroup (cgroup v2):
// the lower of memory.high, above which the kernel throttles and reclaims,
// and memory.max. It returns 0 when there is none.
func cgroupLimit(procCgroup, root string) int64 {
	data, err := os.ReadFile(procCgroup)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		dir := filepath.Join(root, filepath.Clean("/"+path))
		limit := int64(0)
		for _, f := range []string{"memory.high", "memory.max"} {
			raw, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				continue
			}
			n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
			if err != nil { // "max": no limit
				continue
			}
			if limit == 0 || n < limit {
				limit = n
			}
		}
		return limit
	}
	return 0
}

package memlimit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupLimit(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "cgroup")
	unit := filepath.Join(dir, "fs", "system.slice", "wpatrol.service")
	os.MkdirAll(unit, 0o755)
	os.WriteFile(proc, []byte("0::/system.slice/wpatrol.service\n"), 0o644)

	os.WriteFile(filepath.Join(unit, "memory.max"), []byte("536870912\n"), 0o644)
	if got := cgroupLimit(proc, filepath.Join(dir, "fs")); got != 536870912 {
		t.Errorf("limit = %d", got)
	}
	os.WriteFile(filepath.Join(unit, "memory.max"), []byte("max\n"), 0o644)
	if got := cgroupLimit(proc, filepath.Join(dir, "fs")); got != 0 {
		t.Errorf("no limit: %d", got)
	}
	// MemoryHigh below MemoryMax: the lower one counts.
	os.WriteFile(filepath.Join(unit, "memory.max"), []byte("1073741824\n"), 0o644)
	os.WriteFile(filepath.Join(unit, "memory.high"), []byte("402653184\n"), 0o644)
	if got := cgroupLimit(proc, filepath.Join(dir, "fs")); got != 402653184 {
		t.Errorf("high and max: %d", got)
	}
	os.WriteFile(filepath.Join(unit, "memory.high"), []byte("max\n"), 0o644)
	if got := cgroupLimit(proc, filepath.Join(dir, "fs")); got != 1073741824 {
		t.Errorf("max only: %d", got)
	}
	// cgroup v1 only: nothing to read.
	os.WriteFile(proc, []byte("4:memory:/user.slice\n"), 0o644)
	if got := cgroupLimit(proc, filepath.Join(dir, "fs")); got != 0 {
		t.Errorf("cgroup v1: %d", got)
	}
}

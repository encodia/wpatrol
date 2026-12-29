package reports

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/findings"
)

func report(start time.Time) Report {
	return Report{Server: "web-01", Version: "test", Start: start, End: start.Add(time.Minute), Report: checks.Report{
		Findings: []findings.Finding{{Severity: findings.Critical, Check: "uploads-php", Site: "/srv/a", Path: "/srv/a/x.php", Message: "PHP file in uploads", Category: findings.Compromise}},
	}}
}

func TestSaveKeepsTheLastReports(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	start := time.Date(2026, 12, 29, 3, 17, 42, 0, time.Local)
	for i := 0; i < 5; i++ {
		if _, err := Save(dir, 3, report(start.Add(time.Duration(i)*time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Name != "scan-2026-12-29T05-17-42" || entries[2].Name != "scan-2026-12-29T07-17-42" {
		t.Fatalf("entries: %+v", entries)
	}
	if info, _ := os.Stat(entries[0].Path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", info.Mode())
	}
	latest, err := Find(dir, "")
	if err != nil || latest.Name != "scan-2026-12-29T07-17-42" {
		t.Fatalf("latest: %+v %v", latest, err)
	}
	r, err := Load(latest.Path)
	if err != nil {
		t.Fatal(err)
	}
	if f := r.Findings; len(f) != 1 || f[0].Severity != findings.Critical || f[0].Category != findings.Compromise || r.Server != "web-01" {
		t.Errorf("round trip: %+v", r)
	}
	for _, name := range []string{"scan-2026-12-29T06-17-42", "2026-12-29T06-17-42", "scan-2026-12-29T06-17-42.json"} {
		if e, err := Find(dir, name); err != nil || e.Name != "scan-2026-12-29T06-17-42" {
			t.Errorf("Find(%q) = %+v, %v", name, e, err)
		}
	}
}

func TestSaveSameSecond(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 29, 3, 17, 42, 0, time.Local)
	Save(dir, 10, report(start))
	Save(dir, 10, report(start))
	entries, _ := List(dir)
	if len(entries) != 2 || entries[1].Name != "scan-2026-12-29T03-17-42-2" {
		t.Errorf("entries: %+v", entries)
	}
}

func TestKeepZeroSavesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	if path, err := Save(dir, 0, report(time.Now())); path != "" || err != nil {
		t.Errorf("Save with keep 0: %q, %v", path, err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("directory created with keep 0")
	}
}

func TestOtherFilesAreLeftAlone(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	Save(dir, 1, report(time.Now()))
	Save(dir, 1, report(time.Now().Add(time.Hour)))
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("a file that is not a report was removed")
	}
}

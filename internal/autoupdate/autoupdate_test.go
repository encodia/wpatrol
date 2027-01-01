package autoupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/update"
)

type fakeReleases struct {
	latest       string
	published    time.Time
	publishedErr error
	downloads    int
}

func (f *fakeReleases) Latest(context.Context) (string, error) { return f.latest, nil }
func (f *fakeReleases) Published(context.Context, string) (time.Time, error) {
	return f.published, f.publishedErr
}
func (f *fakeReleases) Download(_ context.Context, tag, _, _ string) ([]byte, error) {
	f.downloads++
	return []byte("binary " + tag), nil
}

func newJob(t *testing.T, policy update.Policy, rel *fakeReleases, now time.Time) Job {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "wpatrol")
	os.WriteFile(bin, []byte("binary v0.12.2"), 0o755)
	return Job{
		Policy: policy, Delay: 48 * time.Hour, Current: "v0.12.2", Binary: bin, GOOS: "linux", GOARCH: "amd64",
		StateFile: filepath.Join(dir, "state", "update-state.json"), Releases: rel,
		Install: update.InstallChecked, Now: func() time.Time { return now },
	}
}

func binary(t *testing.T, j Job) string {
	data, _ := os.ReadFile(j.Binary)
	return string(data)
}

func TestRun(t *testing.T) {
	now := time.Date(2026, 12, 3, 4, 12, 0, 0, time.UTC)
	ctx := context.Background()

	if r := newJob(t, update.Off, &fakeReleases{latest: "v0.12.3"}, now).Run(ctx); r.Outcome != Disabled {
		t.Errorf("off: %+v", r)
	}
	j := newJob(t, update.Patch, &fakeReleases{latest: "v0.12.3"}, now)
	j.Current = "dev"
	if r := j.Run(ctx); r.Outcome != DevBuild {
		t.Errorf("dev build: %+v", r)
	}
	if r := newJob(t, update.Patch, &fakeReleases{latest: "v0.12.2"}, now).Run(ctx); r.Outcome != UpToDate {
		t.Errorf("up to date: %+v", r)
	}
	if r := newJob(t, update.Patch, &fakeReleases{latest: "v0.13.0"}, now).Run(ctx); r.Outcome != NotAllowed || r.Notify {
		t.Errorf("minor with patch policy: %+v", r)
	}

	// Published 10 hours ago: installed only after 48.
	rel := &fakeReleases{latest: "v0.12.3", published: now.Add(-10 * time.Hour)}
	j = newJob(t, update.Patch, rel, now)
	if r := j.Run(ctx); r.Outcome != Waiting || !r.Until.Equal(now.Add(38*time.Hour)) || rel.downloads != 0 {
		t.Errorf("waiting: %+v", r)
	}
	later := now.Add(39 * time.Hour)
	j.Now = func() time.Time { return later }
	if r := j.Run(ctx); r.Outcome != Updated || !r.Notify || binary(t, j) != "binary v0.12.3" {
		t.Errorf("updated: %+v, binary %q", r, binary(t, j))
	}
	if prev, _ := os.ReadFile(update.PrevPath(j.Binary)); string(prev) != "binary v0.12.2" {
		t.Errorf("the previous version must be kept for --rollback, got %q", prev)
	}
}

func TestRunDelayZero(t *testing.T) {
	now := time.Now()
	j := newJob(t, update.Patch, &fakeReleases{latest: "v0.12.3", published: now.Add(-time.Minute)}, now)
	j.Delay = 0
	if r := j.Run(context.Background()); r.Outcome != Updated {
		t.Errorf("delay 0: %+v", r)
	}
}

// Without the publication date, the delay counts from the first time this
// server saw the release.
func TestRunDelayFromFirstSeen(t *testing.T) {
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	j := newJob(t, update.Patch, &fakeReleases{latest: "v0.12.3", publishedErr: errors.New("API rate limit")}, now)
	if r := j.Run(context.Background()); r.Outcome != Waiting {
		t.Fatalf("first run: %+v", r)
	}
	j.Now = func() time.Time { return now.Add(24 * time.Hour) }
	if r := j.Run(context.Background()); r.Outcome != Waiting {
		t.Errorf("one day later: %+v", r)
	}
	j.Now = func() time.Time { return now.Add(48 * time.Hour) }
	if r := j.Run(context.Background()); r.Outcome != Updated {
		t.Errorf("two days later: %+v", r)
	}
}

// A release that fails its check is not installed, and the failure is
// notified once.
func TestRunCheckFails(t *testing.T) {
	now := time.Now()
	j := newJob(t, update.Patch, &fakeReleases{latest: "v0.12.3", published: now.Add(-72 * time.Hour)}, now)
	j.Check = func(path, tag string) error {
		if data, _ := os.ReadFile(path); string(data) != "binary "+tag {
			t.Errorf("checked %q", data)
		}
		return errors.New("v0.12.3 does not accept the configuration")
	}
	r := j.Run(context.Background())
	if r.Outcome != Failed || !r.Notify || binary(t, j) != "binary v0.12.2" {
		t.Errorf("first failure: %+v, binary %q", r, binary(t, j))
	}
	if r := j.Run(context.Background()); r.Outcome != Failed || r.Notify {
		t.Errorf("second failure must not be notified again: %+v", r)
	}
	entries, _ := os.ReadDir(filepath.Dir(j.Binary))
	for _, e := range entries {
		if e.Name() != "wpatrol" && e.Name() != "state" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

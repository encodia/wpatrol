// Package autoupdate is the daily update job: it installs the new
// releases allowed by the update policy of the configuration, once they
// have been published for the configured delay, after trying them.
package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/encodia/wpatrol/internal/update"
)

// Releases is what the job needs from the release repository.
type Releases interface {
	Latest(ctx context.Context) (string, error)
	Published(ctx context.Context, tag string) (time.Time, error)
	Download(ctx context.Context, tag, goos, goarch string) ([]byte, error)
}

// Job describes one run.
type Job struct {
	Policy  update.Policy
	Delay   time.Duration
	Current string // the installed version
	Binary  string // path of the installed binary
	GOOS    string
	GOARCH  string
	// StateFile remembers what was seen and notified.
	StateFile string
	Releases  Releases
	// Check tries a downloaded binary of release tag before it replaces
	// the current one.
	Check func(path, tag string) error
	// Install replaces the binary (update.InstallChecked in production).
	Install func(bin string, data []byte, check func(string) error) error
	Now     func() time.Time
}

// Outcome is what a run did.
type Outcome int

const (
	// Disabled: update.auto is off.
	Disabled Outcome = iota
	// DevBuild: not a release, never replaced.
	DevBuild
	// UpToDate: no newer release.
	UpToDate
	// NotAllowed: the latest release is not covered by the policy; the
	// scans notify it as available.
	NotAllowed
	// Waiting: the release has not been published for the delay yet.
	Waiting
	// Updated: the release was installed.
	Updated
	// Failed: the release could not be installed.
	Failed
)

// Result describes a run.
type Result struct {
	Outcome Outcome
	Latest  string
	// Until is when a waiting release will be installed.
	Until time.Time
	Err   error
	// Notify is true when the outcome must be notified: always for
	// Updated, once per release for Failed.
	Notify bool
}

type state struct {
	// FirstSeen is when this server first saw a release: the delay counts
	// from it when the publication date cannot be read.
	FirstSeen map[string]time.Time `json:"first_seen,omitempty"`
	// FailureNotified is the last release whose failure was notified.
	FailureNotified string `json:"failure_notified,omitempty"`
}

// Run checks for a new release and installs it when the policy allows it.
func (j Job) Run(ctx context.Context) Result {
	switch {
	case j.Policy == update.Off || j.Policy == "":
		return Result{Outcome: Disabled}
	case !update.IsRelease(j.Current):
		return Result{Outcome: DevBuild}
	}
	latest, err := j.Releases.Latest(ctx)
	if err != nil {
		return Result{Outcome: Failed, Err: err}
	}
	res := Result{Latest: latest}
	if !update.Newer(latest, j.Current) {
		res.Outcome = UpToDate
		return res
	}
	if !j.Policy.Allows(j.Current, latest) {
		res.Outcome = NotAllowed
		return res
	}

	st := loadState(j.StateFile)
	now := j.Now()
	if _, ok := st.FirstSeen[latest]; !ok {
		st.FirstSeen[latest] = now
	}
	published, err := j.Releases.Published(ctx, latest)
	if err != nil {
		published = st.FirstSeen[latest]
	}
	if until := published.Add(j.Delay); now.Before(until) {
		res.Outcome, res.Until = Waiting, until
		_ = saveState(j.StateFile, st)
		return res
	}

	err = j.install(ctx, latest)
	if err != nil {
		res.Outcome, res.Err = Failed, err
		res.Notify = st.FailureNotified != latest
		st.FailureNotified = latest
	} else {
		res.Outcome, res.Notify = Updated, true
		st = state{FirstSeen: map[string]time.Time{}}
	}
	if err := saveState(j.StateFile, st); err != nil && res.Err == nil {
		res.Err = err
	}
	return res
}

func (j Job) install(ctx context.Context, tag string) error {
	data, err := j.Releases.Download(ctx, tag, j.GOOS, j.GOARCH)
	if err != nil {
		return err
	}
	var check func(string) error
	if j.Check != nil {
		check = func(path string) error { return j.Check(path, tag) }
	}
	err = j.Install(j.Binary, data, check)
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("cannot replace %s: permission denied", j.Binary)
	}
	return err
}

func loadState(path string) state {
	st := state{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	if st.FirstSeen == nil {
		st.FirstSeen = map[string]time.Time{}
	}
	return st
}

func saveState(path string, st state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

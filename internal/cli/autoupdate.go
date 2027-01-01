package cli

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/autoupdate"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/notify"
	"github.com/encodia/wpatrol/internal/update"
	"github.com/encodia/wpatrol/internal/version"
)

// updateStateFile, in the state directory, is the memory of the update job.
const updateStateFile = "update-state.json"

// releases is the release repository; tests replace it.
var releases = func() autoupdate.Releases { return update.New() }

// runAutoUpdate is `wpatrol self-update --auto`, run daily by the update
// job: it installs what update.auto allows and notifies the outcome.
func runAutoUpdate(cmd *cobra.Command, bin string) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	out, errOut := styles(cmd)
	w := cmd.OutOrStdout()
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
	defer cancel()

	job := autoupdate.Job{
		Policy: cfg.UpdatePolicy(), Delay: cfg.UpdateDelay(),
		Current: version.Version, Binary: bin, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		StateFile: filepath.Join(cfg.StateDir, updateStateFile),
		Releases:  releases(), Check: checkBinary(cfg), Install: update.InstallChecked, Now: time.Now,
	}
	res := job.Run(ctx)
	switch res.Outcome {
	case autoupdate.Disabled:
		fmt.Fprintln(w, out.dim("Automatic updates are off (update.auto in the configuration)."))
	case autoupdate.DevBuild:
		fmt.Fprintln(w, out.dim("Development build: not updated automatically."))
	case autoupdate.UpToDate:
		fmt.Fprintln(w, out.success(fmt.Sprintf("wpatrol %s is up to date.", version.Version)))
	case autoupdate.NotAllowed:
		fmt.Fprintln(w, out.warn(fmt.Sprintf("wpatrol %s is available, but update.auto: %s does not install it: read the release notes, then run `wpatrol self-update`.", res.Latest, job.Policy)))
	case autoupdate.Waiting:
		fmt.Fprintln(w, out.dim(fmt.Sprintf("wpatrol %s will be installed from %s (update.delay).", res.Latest, res.Until.Local().Format("2006-01-02 15:04"))))
	case autoupdate.Updated:
		fmt.Fprintln(w, out.success(fmt.Sprintf("Updated %s → %s (%s).", version.Version, res.Latest, bin)))
	case autoupdate.Failed:
		fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, "automatic update failed: "+res.Err.Error()))
	}

	if res.Notify {
		u := notify.Update{Installed: version.Version, Latest: res.Latest, Done: res.Outcome == autoupdate.Updated}
		if res.Outcome == autoupdate.Failed {
			u.Failed = res.Err.Error()
		}
		if channels := notify.FromConfig(cfg); len(channels) > 0 {
			if err := notify.SendUpdate(ctx, cfg, channels, u); err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, "notification failed: "+err.Error()))
			}
		}
	}
	if res.Outcome == autoupdate.Failed {
		return exitError{ExitError}
	}
	return nil
}

// checkBinary tries a downloaded release before it replaces the installed
// one: it must start and report its version, and accept the configuration.
func checkBinary(cfg *config.Config) func(path, tag string) error {
	return func(path, tag string) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		v, err := exec.CommandContext(ctx, path, "version").Output()
		if err != nil {
			return fmt.Errorf("the new binary does not start: %v", err)
		}
		if !strings.Contains(string(v), tag) {
			return fmt.Errorf("the new binary reports %q instead of %s", strings.TrimSpace(string(v)), tag)
		}
		args := []string{"config", "check", "--color", "never"}
		if cfg.Path != "" {
			args = append(args, "--config", cfg.Path)
		}
		if out, err := exec.CommandContext(ctx, path, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s does not accept the configuration: %s", tag, lastLine(string(out)))
		}
		return nil
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

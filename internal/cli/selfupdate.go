package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/update"
	"github.com/encodia/wpatrol/internal/version"
)

func newSelfUpdateCmd() *cobra.Command {
	var check, force, rollback, auto bool
	var target string
	cmd := &cobra.Command{
		Use:   "self-update",
		Short: "Update wpatrol to the latest signed release",
		Long: "Download the latest release, verify its minisign signature and checksum, and\n" +
			"replace this binary. The previous binary is kept for --rollback.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()

			bin, err := os.Executable()
			if err != nil {
				return err
			}
			if bin, err = filepath.EvalSymlinks(bin); err != nil {
				return err
			}

			if auto {
				return runAutoUpdate(cmd, bin)
			}
			if rollback {
				if err := update.Rollback(bin); err != nil {
					return err
				}
				fmt.Fprintln(w, out.success("Previous version restored: "+describeBinary(bin)))
				return nil
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()
			u := update.New()

			tag := target
			if tag == "" {
				if tag, err = u.Latest(ctx); err != nil {
					return err
				}
			}
			current := version.Version
			switch {
			case check:
				if update.Newer(tag, current) {
					fmt.Fprintf(w, "%sUpdate available: %s → %s. Run `wpatrol self-update`.\n", out.emoji("⬆️"), current, tag)
					return exitError{ExitFindings}
				}
				fmt.Fprintln(w, out.success(fmt.Sprintf("wpatrol %s is up to date (latest release: %s).", current, tag)))
				return nil
			case !force && target == "" && !update.Newer(tag, current):
				fmt.Fprintln(w, out.success(fmt.Sprintf("wpatrol %s is up to date (latest release: %s).", current, tag)))
				return nil
			}

			if !update.IsRelease(tag) {
				return fmt.Errorf("%q is not a release version (expected e.g. v1.2.3)", tag)
			}
			fmt.Fprintf(w, "%sDownloading wpatrol %s for %s/%s...\n", out.emoji("⬇️"), tag, runtime.GOOS, runtime.GOARCH)
			data, err := u.Download(ctx, tag, runtime.GOOS, runtime.GOARCH)
			if err != nil {
				return err
			}
			fmt.Fprintln(w, out.dim("Signature and checksum verified."))
			if err := update.Install(bin, data); err != nil {
				if errors.Is(err, os.ErrPermission) {
					return fmt.Errorf("cannot replace %s: run the command as root", bin)
				}
				return err
			}
			fmt.Fprintln(w, out.success(fmt.Sprintf("Updated %s → %s (%s).", current, tag, bin)))
			fmt.Fprintln(w, out.dim("If something goes wrong: wpatrol self-update --rollback"))
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only check whether an update is available (exit code 1 if it is)")
	cmd.Flags().BoolVar(&force, "force", false, "reinstall even if the current version is up to date")
	cmd.Flags().StringVar(&target, "version", "", "install a specific release, e.g. v0.2.0 (also older ones)")
	cmd.Flags().BoolVar(&rollback, "rollback", false, "restore the version replaced by the last update")
	cmd.Flags().BoolVar(&auto, "auto", false, "install what update.auto of the configuration allows, and notify it (run daily by the update job)")
	for _, f := range []string{"check", "force", "version", "rollback"} {
		cmd.MarkFlagsMutuallyExclusive("auto", f)
	}
	cmd.MarkFlagsMutuallyExclusive("check", "rollback")
	cmd.MarkFlagsMutuallyExclusive("version", "rollback")
	return cmd
}

// describeBinary returns the version line of a wpatrol binary.
func describeBinary(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return bin
	}
	return strings.TrimSpace(string(out))
}

// Package cli wires the command-line interface together.
package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/config"
)

// Exit codes. Scripts and the systemd unit rely on them, so they must stay stable.
const (
	ExitOK       = 0 // scan completed, nothing to report
	ExitFindings = 1 // scan completed, findings reported
	ExitError    = 2 // the tool itself failed (bad flags, unreadable paths, ...)
)

// exitError lets a command choose its exit code without printing an extra error.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// Flags shared by every command.
var (
	colorMode  string
	configPath string
)

// loadConfig reads the configuration file and prints its warnings.
func loadConfig(cmd *cobra.Command) (*config.Config, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	_, errOut := styles(cmd)
	for _, w := range cfg.Warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), errOut.warn("warning: "+w))
	}
	return cfg, nil
}

// styles returns the styles for a command's standard output and error.
func styles(cmd *cobra.Command) (out, errOut style) {
	return newStyle(cmd.OutOrStdout(), colorMode), newStyle(cmd.ErrOrStderr(), colorMode)
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "wpatrol",
		Short:         "Patrol a server's WordPress sites for compromises and security issues",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return validColorMode(colorMode)
		},
	}
	colorMode, configPath = colorAuto, ""
	root.PersistentFlags().StringVar(&configPath, "config", "",
		"configuration file (default "+config.DefaultPath+", or ~/.config/wpatrol/config.yaml when not root; used only if it exists)")
	root.PersistentFlags().StringVar(&colorMode, "color", colorAuto,
		"colored output with emoji: auto (only on a terminal), always or never; NO_COLOR is honoured")
	root.AddCommand(newVersionCmd(), newSitesCmd(), newScanCmd(), newNotifyCmd(), newConfigCmd(), newScheduleCmd(), newSelfUpdateCmd(), newAdminsCmd(), newVulnerabilitiesCmd(), newIntegrityCmd(), newApproveCmd(), newReportCmd())
	return root
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	err := newRootCmd().Execute()
	if err == nil {
		return ExitOK
	}
	var ee exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	return ExitError
}

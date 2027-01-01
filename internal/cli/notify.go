package cli

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/heartbeat"
	"github.com/encodia/wpatrol/internal/notify"
)

func newNotifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notify",
		Short: "Manage notifications",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "Send a test message to every configured notification channel, and the heartbeat",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			channels := notify.FromConfig(cfg)
			if len(channels) == 0 {
				return fmt.Errorf("no notification channel configured in %s (see `wpatrol config example`)", configName(cfg.Path))
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()

			results := notify.Test(ctx, cfg, channels)
			names := make([]string, 0, len(results))
			for n := range results {
				names = append(names, n)
			}
			sort.Strings(names)

			out, _ := styles(cmd)
			failed := false
			for _, n := range names {
				if err := results[n]; err != nil {
					failed = true
					// Errors already start with the channel name.
					fmt.Fprintf(cmd.OutOrStdout(), "%s%s\n", out.emoji("❌"), out.paint(ansiRed, err.Error()))
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), out.success(n+": test message sent"))
				}
			}
			if cfg.Heartbeat != nil {
				if err := sendHeartbeat(ctx, cmd, cfg, heartbeat.Result{Message: "test from wpatrol notify test"}); err != nil {
					failed = true
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), out.success("heartbeat: sent (the monitor shows the server as up)"))
				}
			}
			if failed {
				return exitError{ExitError}
			}
			return nil
		},
	})
	return cmd
}

func configName(path string) string {
	if path == "" {
		return "the configuration file"
	}
	return path
}

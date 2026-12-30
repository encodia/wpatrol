package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/schedule"
)

// lastScanFile, in the state directory, receives the output of the last
// scan started by the user's crontab.
const lastScanFile = "last-scan.txt"

func userStatus(cmd *cobra.Command, out style) error {
	w := cmd.OutOrStdout()
	lines := schedule.InstalledUser()
	if len(lines) == 0 {
		fmt.Fprintln(w, out.warn("No schedule installed: run `wpatrol schedule install`."))
		return nil
	}
	fmt.Fprintln(w, "In your crontab:")
	for _, l := range lines {
		fmt.Fprintln(w, out.dim("  "+l))
	}
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	last := filepath.Join(cfg.StateDir, lastScanFile)
	if info, err := os.Stat(last); err == nil {
		fmt.Fprintf(w, "Last run: %s · output: %s\n", info.ModTime().Format("2006-01-02 15:04"), last)
	} else {
		fmt.Fprintln(w, out.dim("No scheduled run yet."))
	}
	return nil
}

// systemRunner runs a command, showing its output only on failure.
func systemRunner(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func newScheduleCmd() *cobra.Command {
	var root string
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Manage the daily automatic scan (systemd timer or cron)",
		Long: "Manage the daily automatic scan. As root: a systemd timer, or an /etc/cron.d\n" +
			"entry without systemd. As an ordinary user: an entry in the user's crontab.",
	}
	cmd.PersistentFlags().StringVar(&root, "root-dir", "", "filesystem prefix (testing only)")
	cmd.PersistentFlags().MarkHidden("root-dir")

	var times []string
	var timezone string
	install := &cobra.Command{
		Use:   "install",
		Short: "Install or update the daily scan",
		Long: "Install the daily `wpatrol scan --notify`. With systemd a hardened service and a\n" +
			"timer are installed (low CPU and I/O priority, read-only filesystem); without\n" +
			"systemd an /etc/cron.d entry is written. Run by an ordinary user, the scan is\n" +
			"added to the user's crontab, keeping its other entries. Running it again\n" +
			"replaces the schedule.",
		Example: "  wpatrol schedule install\n" +
			"  wpatrol schedule install --times 05:00,14:00 --timezone Europe/Rome\n\n" +
			"Without --times and --timezone an installed schedule keeps its times. An hourly\n" +
			"job that refreshes the vulnerability feed is installed too, at a minute of the\n" +
			"hour derived from this server's machine ID, and a daily job that installs the\n" +
			"new releases allowed by update.auto (it does nothing while that is off).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			bin, err := os.Executable()
			if err != nil {
				return err
			}
			if bin, err = filepath.EvalSymlinks(bin); err != nil {
				return err
			}
			user := config.UserMode() && root == ""
			// Without --times and --timezone the installed schedule keeps
			// its times: reinstalling only updates the units.
			var curTimes []string
			var curZone string
			var ok bool
			if user {
				curTimes, curZone, ok = schedule.CurrentUser()
			} else {
				curTimes, curZone, ok = schedule.Current(root)
			}
			if ok && !cmd.Flags().Changed("times") {
				times = curTimes
			}
			if ok && !cmd.Flags().Changed("timezone") && !cmd.Flags().Changed("times") {
				timezone = curZone
			}
			opts := schedule.Options{Times: times, Timezone: timezone, Binary: bin, Root: root, FeedMinute: schedule.FeedMinute(root)}
			opts.UpdateHour, opts.UpdateMinute = schedule.UpdateTime(root)
			var res schedule.Result
			if user {
				cfg, err := loadConfig(cmd)
				if err != nil {
					return err
				}
				if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
					return err
				}
				opts.Output = filepath.Join(cfg.StateDir, lastScanFile)
				res, err = schedule.InstallUser(opts)
				if err != nil {
					return err
				}
			} else {
				opts.Writable = writableDirs(cmd, root)
				if res, err = schedule.Install(opts, systemRunner); err != nil {
					return err
				}
			}
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			zone := timezone
			if zone == "" {
				zone = "server time"
			}
			fmt.Fprintln(w, out.success(fmt.Sprintf("Daily scan scheduled with %s at %s (%s).", res.Backend, strings.Join(times, ", "), zone)))
			for _, f := range res.Files {
				fmt.Fprintln(w, out.dim("  "+f))
			}
			fmt.Fprintln(w, out.dim(fmt.Sprintf("Vulnerability feed refreshed hourly at minute %02d (this server's own minute; it downloads at most once a day).", opts.FeedMinute)))
			fmt.Fprintln(w, out.dim(fmt.Sprintf("New releases checked daily at %02d:%02d server time; installed only as update.auto in the configuration allows (off by default).", opts.UpdateHour, opts.UpdateMinute)))
			switch res.Backend {
			case "systemd":
				fmt.Fprintln(w, out.dim("Next runs: systemctl list-timers 'wpatrol*' · logs: journalctl -u wpatrol -u wpatrol-feed -u wpatrol-update"))
			case "crontab":
				fmt.Fprintln(w, out.dim("Entries: crontab -l · output of the last run: "+opts.Output))
			}
			return nil
		},
	}
	install.Flags().StringSliceVar(&times, "times", schedule.DefaultTimes, "daily times, HH:MM, comma-separated (default: the installed ones, or 05:00,14:00)")
	install.Flags().StringVar(&timezone, "timezone", "", "IANA time zone for the times, e.g. Europe/Rome (default: the server's)")

	remove := &cobra.Command{
		Use:   "remove",
		Short: "Remove the daily scan",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var removed []string
			var err error
			if config.UserMode() && root == "" {
				removed, err = schedule.RemoveUser()
			} else {
				removed, err = schedule.Remove(root, systemRunner)
			}
			if err != nil {
				return err
			}
			out, _ := styles(cmd)
			if len(removed) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), out.warn("No schedule installed."))
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), out.success("Daily scan removed."))
			for _, f := range removed {
				fmt.Fprintln(cmd.OutOrStdout(), out.dim("  "+f))
			}
			return nil
		},
	}

	status := &cobra.Command{
		Use:   "status",
		Short: "Show the installed schedule",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			if config.UserMode() && root == "" {
				return userStatus(cmd, out)
			}
			files := schedule.Installed(root)
			if len(files) == 0 {
				fmt.Fprintln(w, out.warn("No schedule installed: run `wpatrol schedule install`."))
				return nil
			}
			for _, f := range files {
				fmt.Fprintln(w, out.dim(f))
			}
			if schedule.HasSystemd(root) && root == "" {
				timers, _ := exec.Command("systemctl", "list-timers", "wpatrol.timer", "wpatrol-feed.timer", "wpatrol-update.timer", "--no-pager").CombinedOutput()
				fmt.Fprintf(w, "\n%s", timers)
				last, _ := exec.Command("systemctl", "show", "wpatrol.service", "-p", "Result", "-p", "ExecMainStatus", "--value").Output()
				if fields := strings.Fields(string(last)); len(fields) == 2 {
					fmt.Fprintf(w, "Last run: result %s, exit code %s (0 = clean, 1 = findings, 2 = incomplete or failed)\n", fields[0], fields[1])
				}
			}
			return nil
		},
	}

	cmd.AddCommand(install, remove, status)
	return cmd
}

// writableDirs are the directories of the configuration the scan writes to
// outside /var/lib/wpatrol and /var/log/wpatrol, created now: the service
// can only be given write access to existing ones. A configuration that
// cannot be read gives none; the scan reports it.
func writableDirs(cmd *cobra.Command, root string) []string {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return nil
	}
	dirs := []string{cfg.StateDir}
	if cfg.Events.File != "" {
		dirs = append(dirs, filepath.Dir(cfg.Events.File))
	}
	if cfg.ReportsMaxAge() > 0 {
		dirs = append(dirs, cfg.Reports.Dir)
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range dirs {
		d = filepath.Clean(d)
		if seen[d] || within(d, config.DefaultStateDir) || within(d, "/var/log/wpatrol") {
			continue
		}
		seen[d] = true
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// within reports whether path is dir or inside it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+string(filepath.Separator))
}

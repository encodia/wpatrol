package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/events"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/notify"
	"github.com/encodia/wpatrol/internal/reports"
	"github.com/encodia/wpatrol/internal/schedule"
	"github.com/encodia/wpatrol/internal/update"
	"github.com/encodia/wpatrol/internal/version"
)

func newScanCmd() *cobra.Command {
	var flags discoveryFlags
	var sendNotifications, forceSummary, timings bool
	var scheduled, outputFile, level, severity string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan the WordPress installations on this server",
		Long: "Scan the WordPress installations on this server.\n\n" +
			"Exit codes:\n" +
			"  0  nothing to report\n" +
			"  1  findings reported\n" +
			"  2  some checks could not run (and nothing was found), notifications failed, or wpatrol failed\n\n" +
			"With --notify, problems not notified before are sent to the channels in the\n" +
			"configuration file; each problem is notified once.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			// cron entries for times in another time zone run at both the
			// winter and the summer time: the one that does not match exits.
			if scheduled != "" {
				due, err := schedule.Due(scheduled, time.Now())
				if err != nil || !due {
					return err
				}
			}
			// The user's crontab keeps the output of the last scan in a file;
			// a shell redirection would empty it even when the scan exits
			// above.
			if outputFile != "" {
				f, ferr := os.OpenFile(outputFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if ferr != nil {
					return ferr
				}
				defer f.Close()
				cmd.SetOut(f)
				cmd.SetErr(f)
				// err is the named result: the error returned by this command.
				defer func() {
					var ee exitError
					if err != nil && !errors.As(err, &ee) {
						fmt.Fprintln(f, "error:", err)
					}
				}()
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			started := time.Now()
			// The heartbeat of the scheduled scans: findings and checks that
			// could not run are a scan that did its job; failure is set
			// when wpatrol could not (see the end of this function).
			var failure string
			var rep checks.Report
			if sendNotifications && cfg.Heartbeat != nil && partialScan(cmd) == "" {
				defer func() {
					var ee exitError
					if err != nil && !errors.As(err, &ee) && failure == "" {
						failure = err.Error()
					}
					sendHeartbeat(ctx, cmd, cfg, heartbeatResult(rep, failure, time.Since(started)))
				}()
			}
			if sendNotifications && len(cfg.Channels()) == 0 {
				return errors.New("--notify: no notification channel configured (see `wpatrol config example`)")
			}
			var minSeverity findings.Severity
			if severity != "" {
				if minSeverity, err = findings.ParseSeverity(severity); err != nil {
					return fmt.Errorf("--severity: %w", err)
				}
			}
			lvl := cfg.LevelNumber()
			if cmd.Flags().Changed("level") {
				if lvl, err = findings.ParseLevel(level); err != nil {
					return err
				}
			}
			eventsFailed := false
			res, err := flags.find(cmd, cfg)
			if err != nil {
				return err
			}
			env := checks.NewEnv()
			env.StateDir = cfg.StateDir
			env.WordfenceKey = cfg.Vulnerabilities.WordfenceAPIKey
			env.HTTPChecks, env.HTTPConnectTo, env.HTTPProbes = cfg.HTTP.Enabled, cfg.HTTP.ConnectTo, cfg.HTTP.Probes
			// Another feed address, for tests and mirrors.
			env.WordfenceFeedURL = os.Getenv("WPATROL_WORDFENCE_FEED_URL")
			env.FeedInBackground = schedule.FeedJobInstalled("", config.UserMode())
			env.MalwareRules, env.MalwareRulesErr = loadMalwareRules(cfg)
			skips := checks.NewSkips(cfg.Skip)
			rep = checks.RunWith(ctx, res, checks.Default(env), skips)
			checks.Ignore(&rep, checks.NormalizeIgnore(cfg.Ignore))

			if cfg.Events.Enabled() {
				_, errOut := styles(cmd)
				if partial := partialScan(cmd); partial != "" {
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.dim("note: events not recorded: "+partial+" scans only part of the server"))
				} else if _, err := events.Record(cfg.StateDir, rep, events.Run{Server: cfg.ServerName, Version: version.Version, Start: started, End: time.Now()}, eventOutputs(cfg)); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, "events not recorded: "+err.Error()))
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.dim("They will be recorded at the next run."))
					eventsFailed = true
					failure = "events not recorded"
				}
			}

			// The full results, at every level, for wpatrol report: what
			// notifications have no room for.
			reportCmd := ""
			if maxAge := cfg.ReportsMaxAge(); partialScan(cmd) == "" && maxAge > 0 {
				saved := reports.Report{Server: cfg.ServerName, Version: version.Version, Start: started, End: time.Now(), Report: rep}
				saved.Timings = nil
				path, err := reports.Save(cfg.Reports.Dir, maxAge, saved)
				if err != nil {
					_, errOut := styles(cmd)
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, "report: "+err.Error()))
				}
				if path != "" {
					reportCmd = reportCommand()
				}
			}

			// The level filters what is shown and notified; the events keep
			// every finding, for the SIEM to filter.
			checks.ApplyLevel(&rep, lvl)
			// --severity filters only what is shown (and the exit code):
			// notifications get every finding of the level.
			shown := rep
			if severity != "" {
				shown = checks.WithSeverity(rep, minSeverity)
			}
			if flags.jsonOut {
				if err := writeJSON(cmd.OutOrStdout(), shown); err != nil {
					return err
				}
			} else {
				out, errOut := styles(cmd)
				printReport(cmd.OutOrStdout(), out, shown)
				printSkipped(cmd.ErrOrStderr(), errOut, rep.Skipped)
				printNotes(cmd, errOut, env, skips)
			}
			if timings {
				_, errOut := styles(cmd)
				printTimings(cmd.ErrOrStderr(), errOut, rep.Timings, time.Since(started))
			}

			if sendNotifications {
				nres, err := notify.Report(ctx, cfg, rep, notify.FromConfig(cfg),
					notify.RunInfo{Now: time.Now(), Latest: latestRelease(ctx, cfg), ForceSummary: forceSummary, ReportCommand: reportCmd})
				_, errOut := styles(cmd)
				printNotifyResult(cmd.ErrOrStderr(), errOut, nres)
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, "notification failed: "+err.Error()))
					fmt.Fprintln(cmd.ErrOrStderr(), errOut.dim("The problems will be notified again at the next run."))
					failure = "notification failed: " + err.Error()
					return exitError{ExitError}
				}
			}

			if eventsFailed {
				return exitError{ExitError}
			}
			switch {
			case len(shown.Findings) > 0:
				return exitError{ExitFindings}
			case len(rep.Errors) > 0:
				return exitError{ExitError}
			}
			return nil
		},
	}
	flags.register(cmd)
	cmd.Flags().BoolVar(&sendNotifications, "notify", false, "send new problems to the configured notification channels")
	cmd.Flags().StringVar(&level, "level", "", "what to show and notify, from 1 (signs of an attack) to 5 or max (everything); default: the level of the configuration (3)")
	cmd.Flags().BoolVar(&forceSummary, "summary", false, "with --notify, also send the status summary now")
	cmd.Flags().BoolVar(&timings, "timings", false, "show how long each check took, in total and on the slowest sites")
	cmd.Flags().StringVar(&severity, "severity", "", "show only findings of this severity or higher: critical, high, medium, low, info (notifications are not filtered)")
	cmd.Flags().StringVar(&scheduled, schedule.ScheduledFlag, "", "run only at these times (set by cron entries)")
	cmd.Flags().MarkHidden(schedule.ScheduledFlag)
	cmd.Flags().StringVar(&outputFile, schedule.OutputFlag, "", "write the output to this file (set by the user's crontab)")
	cmd.Flags().MarkHidden(schedule.OutputFlag)
	return cmd
}

// printNotes prints the warnings and hints that follow a scan.
func printNotes(cmd *cobra.Command, errOut style, env *checks.Env, skips *checks.Skips) {
	// Unknown names only mean something on a scan of every site.
	if partialScan(cmd) == "" {
		for _, u := range skips.Unused() {
			fmt.Fprintln(cmd.ErrOrStderr(), errOut.warn("warning: skip: no site matches "+u))
		}
	}
	if rs := env.MalwareRules; rs != nil {
		for _, d := range rs.UnusedDisable {
			fmt.Fprintln(cmd.ErrOrStderr(), errOut.warn("warning: malware_rules.disable: no rule matches "+d))
		}
		if n := len(rs.Skipped); n > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "%s%s\n", errOut.emoji("ℹ️"), errOut.dim(fmt.Sprintf(
				"note: %d of the malware rules were skipped (errors, or YARA features wpatrol does not support): `wpatrol config check` lists them", n)))
		}
	}
	if env.WordfenceKey != "" && !env.FeedInBackground {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s%s\n", errOut.emoji("ℹ️"), errOut.dim(
			"note: the vulnerability feed is downloaded during scans: run `wpatrol schedule install` to refresh it in the background instead"))
	}
	if env.WordfenceKey == "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s%s\n", errOut.emoji("ℹ️"), errOut.dim(
			"note: known vulnerabilities not checked: add a free Wordfence Intelligence API key (vulnerabilities.wordfence_api_key, see `wpatrol config example`)"))
	}
}

// partialScan names the flags that limit a scan to part of the server, ""
// when the scan covers what the configuration says.
func partialScan(cmd *cobra.Command) string {
	var used []string
	for _, f := range []string{"root", "exclude", "max-depth"} {
		if cmd.Flags().Changed(f) {
			used = append(used, "--"+f)
		}
	}
	return strings.Join(used, ", ")
}

func eventOutputs(cfg *config.Config) []events.Output {
	var out []events.Output
	if cfg.Events.File != "" {
		out = append(out, events.File{Path: cfg.Events.File})
	}
	if cfg.Events.Syslog {
		out = append(out, events.Syslog{})
	}
	return out
}

func printNotifyResult(w io.Writer, st style, r notify.Result) {
	switch {
	case r.Changes.Empty() && !r.SummarySent && r.UpdateSent == "":
		fmt.Fprintln(w, st.emoji("📭")+st.dim("Nothing new to notify."))
	case len(r.Sent) > 0:
		var parts []string
		if !r.Changes.Empty() {
			parts = append(parts, fmt.Sprintf("%d new finding(s), %d new unchecked, %d resolved",
				len(r.Changes.New), len(r.Changes.NewErrors), r.Changes.Resolved))
		}
		if r.SummarySent {
			parts = append(parts, "status summary")
		}
		if r.UpdateSent != "" {
			parts = append(parts, "update "+r.UpdateSent+" available")
		}
		fmt.Fprintf(w, "%sNotified via %s: %s.\n", st.emoji("📨"), strings.Join(r.Sent, ", "), strings.Join(parts, "; "))
	}
}

// latestRelease returns the latest wpatrol release for the summary and the
// update notice, or "" for development builds, when disabled or on error:
// a failed check must never fail the scan.
func latestRelease(ctx context.Context, cfg *config.Config) string {
	if !*cfg.Notify.UpdateCheck && cfg.Notify.Summary == "off" {
		return ""
	}
	if !update.IsRelease(version.Version) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tag, err := update.New().Latest(ctx)
	if err != nil {
		return ""
	}
	return tag
}

func printReport(w io.Writer, st style, rep checks.Report) {
	at := ""
	if rep.Level > 0 {
		at = fmt.Sprintf(" at level %d", rep.Level)
	}
	fmt.Fprintf(w, "%sChecked %d site(s)%s with: %s\n", st.emoji("🔍"), len(rep.Sites), at, strings.Join(rep.Checks, ", "))

	bySite := map[string][]findings.Finding{}
	for _, f := range rep.Findings {
		bySite[f.Site] = append(bySite[f.Site], f)
	}
	errsBySite := map[string][]findings.CheckError{}
	for _, e := range rep.Errors {
		errsBySite[e.Site] = append(errsBySite[e.Site], e)
	}

	// Indentation of the second line of a finding, under the message.
	indent := "            "
	if st.on {
		indent = "   " + indent // emoji (2 columns) + space
	}

	for _, s := range rep.Sites {
		fs, errs := bySite[s.WebRoot], errsBySite[s.WebRoot]
		if len(fs) == 0 && len(errs) == 0 {
			continue
		}
		if st.on {
			fmt.Fprintf(w, "\n📁 %s  %s\n", st.bold(s.Name), st.dim(s.WebRoot))
		} else {
			fmt.Fprintf(w, "\n== %s (%s)\n", s.Name, s.WebRoot)
		}
		for _, f := range fs {
			fmt.Fprintf(w, "  %s  %s\n", st.severity(f.Severity), f.Message)
			if f.Path != "" {
				fmt.Fprintf(w, "%s%s\n", indent, st.dim(f.Path))
			}
		}
		for _, e := range errs {
			fmt.Fprintf(w, "  %s  [%s] %s\n", st.warn("NOT CHECKED"), e.Check, e.Message)
		}
	}

	if errs := errsBySite[""]; len(errs) > 0 {
		if st.on {
			fmt.Fprintf(w, "\n🌐 %s\n", st.bold("Every site"))
		} else {
			fmt.Fprintln(w, "\n== Every site")
		}
		for _, e := range errs {
			fmt.Fprintf(w, "  %s  [%s] %s\n", st.warn("NOT CHECKED"), e.Check, e.Message)
		}
	}

	counts := map[findings.Severity]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for sev := findings.Critical; sev >= findings.Info; sev-- {
		if n := counts[sev]; n > 0 {
			parts = append(parts, st.severityCount(sev, n))
		}
	}
	fmt.Fprintln(w)
	if len(parts) == 0 {
		fmt.Fprintln(w, st.success("No findings."))
	} else {
		fmt.Fprintf(w, "%s%s %s.\n", st.emoji("🚨"), st.bold("Findings:"), strings.Join(parts, ", "))
	}
	if len(rep.Excluded) > 0 {
		names := map[string]string{}
		for _, s := range rep.Sites {
			names[s.WebRoot] = s.Name
		}
		fmt.Fprintln(w, st.dim(fmt.Sprintf("%d check(s) excluded by the configuration (skip):", len(rep.Excluded))))
		for _, e := range rep.Excluded {
			line := fmt.Sprintf("  %s on %s", e.Check, names[e.Site])
			if e.Reason != "" {
				line += ": " + e.Reason
			}
			fmt.Fprintln(w, st.dim(line))
		}
	}
	if rep.BelowLevel > 0 {
		fmt.Fprintln(w, st.dim(fmt.Sprintf("%d finding(s) below level %d not shown: use --level max to see them all.", rep.BelowLevel, rep.Level)))
	}
	if rep.BelowSeverity > 0 {
		fmt.Fprintln(w, st.dim(fmt.Sprintf("%d finding(s) below severity %s not shown (--severity).", rep.BelowSeverity, rep.MinSeverity)))
	}
	if rep.Ignored > 0 {
		fmt.Fprintln(w, st.dim(fmt.Sprintf("%d finding(s) not shown: they match the ignore patterns in the configuration.", rep.Ignored)))
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintln(w, st.warn(fmt.Sprintf("%d check(s) could not run: the results above are incomplete.", len(rep.Errors))))
	}
}

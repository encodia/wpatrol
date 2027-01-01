package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/reports"
)

// reportCommand is the command that shows the last report on this server,
// as notifications suggest it.
func reportCommand() string {
	if config.UserMode() {
		return "wpatrol report"
	}
	return "sudo wpatrol report"
}

func newReportCmd() *cobra.Command {
	var list, jsonOut bool
	var level, severity string
	cmd := &cobra.Command{
		Use:   "report [name]",
		Short: "Show the full results of the last scan, or of an earlier one",
		Long: "Every scan of the whole server saves its full results, at every level, in\n" +
			"the reports directory (reports.dir in the configuration), where they are\n" +
			"kept for reports.max_age (90 days by default). report shows the last one,\n" +
			"or the one named, as scan would, without scanning again: notifications\n" +
			"only have room for part of it.",
		Example: "  sudo wpatrol report\n" +
			"  sudo wpatrol report --list\n" +
			"  sudo wpatrol report scan-2026-12-29T03-17-42 --level max\n" +
			"  sudo wpatrol report --severity high --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			lvl := cfg.LevelNumber()
			if cmd.Flags().Changed("level") {
				if lvl, err = findings.ParseLevel(level); err != nil {
					return err
				}
			}
			var minSeverity findings.Severity
			if severity != "" {
				if minSeverity, err = findings.ParseSeverity(severity); err != nil {
					return fmt.Errorf("--severity: %w", err)
				}
			}
			if list {
				if len(args) > 0 {
					return fmt.Errorf("--list takes no report name")
				}
				return withSudoHint(listReports(cmd, cfg.Reports.Dir, lvl))
			}
			name := ""
			if len(args) > 0 {
				name = args[0]
			}
			entry, err := reports.Find(cfg.Reports.Dir, name)
			if err != nil {
				return withSudoHint(err)
			}
			r, err := reports.Load(entry.Path)
			if err != nil {
				return withSudoHint(err)
			}
			rep := r.Report
			checks.ApplyLevel(&rep, lvl)
			if severity != "" {
				rep = checks.WithSeverity(rep, minSeverity)
			}
			if jsonOut {
				r.Report = rep
				return writeJSON(cmd.OutOrStdout(), r)
			}
			out, errOut := styles(cmd)
			fmt.Fprintln(cmd.OutOrStdout(), out.dim(describe(entry, r)))
			printReport(cmd.OutOrStdout(), out, rep)
			printSkipped(cmd.ErrOrStderr(), errOut, rep.Skipped)
			return nil
		},
	}
	cmd.Flags().BoolVar(&list, "list", false, "list the reports kept, oldest first")
	cmd.Flags().StringVar(&level, "level", "", "what to show, from 1 (signs of an attack) to 5 or max (everything); default: the level of the configuration (3)")
	cmd.Flags().StringVar(&severity, "severity", "", "show only findings of this severity or higher: critical, high, medium, low, info")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "print machine-readable JSON")
	return cmd
}

// withSudoHint explains a permission error: reports saved by root's scans
// are readable by root only.
func withSudoHint(err error) error {
	if errors.Is(err, fs.ErrPermission) && !config.UserMode() {
		return fmt.Errorf("%w (the reports are readable by root only: use sudo)", err)
	}
	return err
}

// describe is the first line of a report: which scan it is.
func describe(e reports.Entry, r reports.Report) string {
	return fmt.Sprintf("%s: scan of %s on %s, %s, wpatrol %s",
		e.Name, r.Server, r.Start.Format("2006-01-02 15:04:05 -0700"), r.End.Sub(r.Start).Round(time.Second), r.Version)
}

// listReports prints one line per report: name, sites, findings at the
// level, checks not run.
func listReports(cmd *cobra.Command, dir string, level int) error {
	entries, err := reports.List(dir)
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	out, _ := styles(cmd)
	if len(entries) == 0 {
		fmt.Fprintf(w, "No reports in %s: they are saved by every scan of the whole server.\n", dir)
		return nil
	}
	for _, e := range entries {
		r, err := reports.Load(e.Path)
		if err != nil {
			fmt.Fprintf(w, "%s  %s\n", e.Name, out.warn("unreadable: "+err.Error()))
			continue
		}
		rep := r.Report
		checks.ApplyLevel(&rep, level)
		fmt.Fprintf(w, "%s  %3d site(s)  %s\n", e.Name, len(rep.Sites), countLine(rep))
	}
	fmt.Fprintln(w, out.dim(fmt.Sprintf("Findings at level %d. In %s.", level, dir)))
	return nil
}

// countLine counts the findings of a report by severity, and the checks
// that could not run.
func countLine(rep checks.Report) string {
	counts := map[findings.Severity]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for sev := findings.Critical; sev >= findings.Info; sev-- {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "no findings")
	}
	if len(rep.Errors) > 0 {
		parts = append(parts, fmt.Sprintf("%d not checked", len(rep.Errors)))
	}
	return strings.Join(parts, ", ")
}

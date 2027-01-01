package cli

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/heartbeat"
	"github.com/encodia/wpatrol/internal/schedule"
	"github.com/encodia/wpatrol/internal/update"
)

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect the configuration",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "example",
		Short: "Print a commented example configuration file",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprint(cmd.OutOrStdout(), config.Example())
		},
	}, &cobra.Command{
		Use:   "check",
		Short: "Validate the configuration file and show the effective settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			if cfg.Path == "" {
				fmt.Fprintln(w, out.warn("No configuration file found at "+config.ConfigPath()+": using defaults."))
			} else {
				fmt.Fprintln(w, out.success("Configuration is valid: "+cfg.Path))
			}
			channels := "none"
			if c := cfg.Channels(); len(c) > 0 {
				channels = strings.Join(c, ", ")
			}
			roots := "default"
			if len(cfg.Discovery.Roots) > 0 {
				roots = strings.Join(cfg.Discovery.Roots, ", ")
			}
			fmt.Fprintf(w, "  server name:   %s\n", cfg.ServerName)
			fmt.Fprintf(w, "  roots:         %s\n", roots)
			fmt.Fprintf(w, "  channels:      %s\n", channels)
			fmt.Fprintf(w, "  level:         %d\n", cfg.LevelNumber())
			fmt.Fprintf(w, "  min severity:  %s\n", cfg.Notify.MinSeverity)
			fmt.Fprintf(w, "  state dir:     %s\n", cfg.StateDir)
			fmt.Fprintf(w, "  ignore:        %d pattern(s)\n", len(cfg.Ignore))
			vulns := "off (no Wordfence Intelligence API key)"
			if cfg.Vulnerabilities.WordfenceAPIKey != "" {
				vulns = "on"
			}
			fmt.Fprintf(w, "  vulns check:   %s\n", vulns)
			httpChecks := "off"
			if cfg.HTTP.Enabled {
				httpChecks = "on, to the address of each site"
				if cfg.HTTP.ConnectTo != "" {
					httpChecks = "on, connecting to " + cfg.HTTP.ConnectTo
				}
				if cfg.HTTP.Probes {
					httpChecks += ", with XML-RPC and user probes"
				}
			}
			fmt.Fprintf(w, "  http checks:   %s\n", httpChecks)
			var evs []string
			if cfg.Events.File != "" {
				evs = append(evs, cfg.Events.File)
			}
			if cfg.Events.Syslog {
				evs = append(evs, "syslog")
			}
			if len(evs) == 0 {
				evs = []string{"off"}
			}
			fmt.Fprintf(w, "  events:        %s\n", strings.Join(evs, ", "))
			fmt.Fprintf(w, "  reports:       %s\n", reportsLine(cfg))
			hb := "off"
			if h := cfg.Heartbeat; h != nil {
				// Only the host: the URL holds the token.
				hb = "on, to " + hostOf(h.URL)
				switch {
				case h.FailURL != "":
					hb += ", failures to " + hostOf(h.FailURL)
				case strings.Contains(h.URL, heartbeat.PlaceholderStatus):
					hb += ", failures with {status}"
				default:
					hb += ", failures not reported (the heartbeat stops)"
				}
			}
			fmt.Fprintf(w, "  heartbeat:     %s\n", hb)
			upd := "off"
			if p := cfg.UpdatePolicy(); p != update.Off {
				upd = fmt.Sprintf("%s, releases published at least %s ago", p, formatDelay(cfg.UpdateDelay()))
				if !schedule.UpdateJobInstalled("", config.UserMode()) {
					upd += " " + out.warn("(the daily update job is not installed: run `wpatrol schedule install`)")
				}
			}
			fmt.Fprintf(w, "  auto update:   %s\n", upd)
			// Last: the list of skipped rules can be long, and rules that
			// cannot be loaded are an error.
			if !cfg.MalwareRules.Enabled() {
				fmt.Fprintf(w, "  malware rules: off\n")
				return nil
			}
			// What could be loaded is used even when there is an error.
			rules, err := loadMalwareRules(cfg)
			fmt.Fprintf(w, "  malware rules: %s\n", rulesSummary(rules))
			for _, d := range rules.UnusedDisable {
				fmt.Fprintln(w, out.warn("  malware_rules.disable: no rule matches "+d))
			}
			if len(rules.Skipped) > 0 {
				fmt.Fprintln(w, "  rules skipped (errors, or YARA features wpatrol does not support):")
				printSkippedRules(w, out, rules)
			}
			if err != nil {
				what := "malware rules not loaded: "
				if rules.Len() > 0 {
					what = "some malware rules not loaded: "
				}
				fmt.Fprintln(w, out.warn("  "+what+err.Error()))
				return fmt.Errorf("malware_rules: %w", err)
			}
			return nil
		},
	})
	return cmd
}

func formatDelay(d time.Duration) string {
	switch {
	case d == 0:
		return "0"
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return strings.TrimSuffix(strings.TrimSuffix(d.String(), "0s"), "0m")
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return "?"
}

// reportsLine says where reports are kept and for how long, and whether
// that is the default: people upgrading may not know the setting exists.
func reportsLine(cfg *config.Config) string {
	age := cfg.ReportsMaxAge()
	if age == 0 {
		return "off (reports.max_age: 0)"
	}
	period := age.String()
	if age%(24*time.Hour) == 0 {
		period = fmt.Sprintf("%d days", age/(24*time.Hour))
	}
	line := fmt.Sprintf("%s, kept %s", cfg.Reports.Dir, period)
	if cfg.Reports.MaxAgeDefault {
		line += " (default: set reports.max_age to change it)"
	}
	return line
}

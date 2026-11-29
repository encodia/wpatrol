package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/config"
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
			if !cfg.MalwareRules.Enabled() {
				fmt.Fprintf(w, "  malware rules: off\n")
				return nil
			}
			rules, err := loadMalwareRules(cfg)
			if err != nil {
				fmt.Fprintf(w, "  malware rules: %s\n", out.warn("not loaded: "+err.Error()))
				return fmt.Errorf("malware_rules: %w", err)
			}
			fmt.Fprintf(w, "  malware rules: %s\n", rulesSummary(rules))
			for _, d := range rules.UnusedDisable {
				fmt.Fprintln(w, out.warn("  malware_rules.disable: no rule matches "+d))
			}
			if len(rules.Skipped) > 0 {
				fmt.Fprintln(w, "  rules skipped (YARA features wpatrol does not support):")
				printSkippedRules(w, out, rules)
			}
			return nil
		},
	})
	return cmd
}

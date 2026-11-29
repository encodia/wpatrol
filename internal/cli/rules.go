package cli

import (
	"fmt"
	"io"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/yara"
)

// loadMalwareRules reads the YARA rules of the configuration: nil, nil when
// none are configured.
func loadMalwareRules(cfg *config.Config) (*yara.Rules, error) {
	if !cfg.MalwareRules.Enabled() {
		return nil, nil
	}
	return yara.Load(cfg.MalwareRules.Paths, cfg.MalwareRules.Disable)
}

// rulesSummary describes loaded rules in one line.
func rulesSummary(rs *yara.Rules) string {
	s := fmt.Sprintf("%d rules from %d files", rs.Len(), rs.Files)
	if n := rs.Disabled(); n > 0 {
		s += fmt.Sprintf(", %d disabled", n)
	}
	if n := len(rs.Skipped); n > 0 {
		s += fmt.Sprintf(", %d skipped", n)
	}
	return s
}

// printSkippedRules lists the rules that could not be loaded, and why.
func printSkippedRules(w io.Writer, out style, rs *yara.Rules) {
	const shown = 50
	for i, s := range rs.Skipped {
		if i == shown {
			fmt.Fprintln(w, out.dim(fmt.Sprintf("    … and %d more", len(rs.Skipped)-shown)))
			break
		}
		fmt.Fprintf(w, "    %s %s\n", s.Rule, out.dim("("+s.File+"): "+s.Reason))
	}
}

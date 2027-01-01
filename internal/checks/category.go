package checks

import (
	"strings"

	"github.com/encodia/wpatrol/internal/findings"
)

// checkCategory is the category of the findings of each check.
var checkCategory = map[string]findings.Category{
	"core-integrity":   findings.Compromise,
	"uploads-php":      findings.Compromise,
	"content-malware":  findings.Compromise,
	"plugin-integrity": findings.Compromise,
	"admin-users":      findings.Compromise,
	"database":         findings.Compromise,
	"vulnerabilities":  findings.Exposure,
	"sensitive-files":  findings.Exposure,
	"permissions":      findings.Exposure,
	"hardening":        findings.Exposure,
	"http":             findings.Exposure,
	"outdated":         findings.Hygiene,
	"db-health":        findings.Maintenance,
}

// categoryExceptions are findings of a check that belong elsewhere,
// recognised by a piece of their message.
var categoryExceptions = map[string][]struct {
	contains string
	category findings.Category
}{
	"admin-users": {{"without two-factor", findings.Hygiene}},
	"database":    {{"not found on disk", findings.Maintenance}},
	"permissions": {{"other site(s)", findings.Hygiene}}, // sites sharing a system user
	"hardening":   {{"DISALLOW_FILE_EDIT", findings.Hygiene}},
	"http":        {{"XML-RPC", findings.Hygiene}, {"user names can be listed", findings.Hygiene}},
	"outdated": {
		// Fixes for vulnerabilities already public, and plugins closed
		// for a security issue: usable by attackers now.
		{"has security fixes that are not installed", findings.Exposure},
		{"reason: security", findings.Exposure},
		{"reason: Security", findings.Exposure},
	},
	"db-health": {{"unusual growth", findings.Hygiene}},
}

// Categorize sets the category of the findings that have none.
func Categorize(fs []findings.Finding) {
	for i := range fs {
		if fs[i].Category != "" {
			continue
		}
		fs[i].Category = categoryOf(fs[i])
	}
}

func categoryOf(f findings.Finding) findings.Category {
	for _, e := range categoryExceptions[f.Check] {
		if strings.Contains(f.Message, e.contains) {
			return e.category
		}
	}
	if c, ok := checkCategory[f.Check]; ok {
		return c
	}
	return findings.Compromise
}

// WithSeverity returns a copy of rep with only the findings of severity min
// or higher, counting the others in BelowSeverity.
func WithSeverity(rep Report, min findings.Severity) Report {
	out := rep
	out.MinSeverity = min.String()
	out.Findings = nil
	for _, f := range rep.Findings {
		if f.Severity >= min {
			out.Findings = append(out.Findings, f)
		} else {
			out.BelowSeverity++
		}
	}
	return out
}

// ApplyLevel keeps the findings shown at a level and counts the others in
// rep.BelowLevel.
func ApplyLevel(rep *Report, level int) {
	rep.Level = level
	kept := rep.Findings[:0]
	for _, f := range rep.Findings {
		if f.AtLevel(level) {
			kept = append(kept, f)
		} else {
			rep.BelowLevel++
		}
	}
	rep.Findings = kept
}

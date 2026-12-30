// Package notify sends scan results to Discord, Slack, Telegram and by email.
package notify

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/update"
)

// Message is what a notification carries, independent of the channel.
type Message struct {
	Server  string
	Version string
	// Level is the level the findings were filtered at (0: none).
	Level int
	// Names maps a site's web root to its short name.
	Names map[string]string
	Changes
	// Test marks a message sent by `wpatrol notify test`.
	Test bool
	// Summary, when set, makes this the periodic status report.
	Summary *Summary
	// Update, when set, makes this a "new version available" notice.
	Update *Update
	// ReportCommand shows the full results of the scan on the server,
	// when they were saved: messages only have room for part of them.
	ReportCommand string
}

// fullReport is the command that shows on the server what a message has no
// room for.
func (m Message) fullReport() string {
	if m.ReportCommand != "" {
		return m.ReportCommand
	}
	return "wpatrol scan"
}

// Update describes a wpatrol release: available, installed by the update
// job, or whose automatic installation failed.
type Update struct {
	Installed string
	Latest    string
	// Done: the update job installed Latest over Installed.
	Done bool
	// Failed is why the update job could not install Latest.
	Failed string
	// Manual is the update policy that does not cover Latest ("patch",
	// "minor"): it must be installed by hand. "" when updates are off.
	Manual string
}

// Summary is the periodic status report of a server.
type Summary struct {
	Period  string // "weekly" or "daily"
	Sites   int
	Skipped int
	Scan    time.Time
	// Unchecked counts checks that could not run in this scan.
	Unchecked int
	// BelowLevel counts the findings hidden by the level.
	BelowLevel int
	// Excluded counts checks not run on a site because of the
	// configuration (skip).
	Excluded int
	// Open are the current problems at or above the notification threshold.
	Open []findings.Finding
	// Latest is the latest release ("" when it could not be checked).
	Latest string
}

// UpdateLine describes the installed version against the latest release.
func (s Summary) UpdateLine(installed string) (text string, available bool) {
	switch {
	case s.Latest == "":
		return "wpatrol " + installed + " (could not check for updates)", false
	case newer(s.Latest, installed):
		return "wpatrol " + installed + " → " + s.Latest + " available: sudo wpatrol self-update", true
	default:
		return "wpatrol " + installed + " (up to date)", false
	}
}

var newer = update.Newer

// siteGroup is one site's new problems.
type siteGroup struct {
	WebRoot  string
	Name     string
	Findings []findings.Finding
	Errors   []findings.CheckError
}

func (m Message) bySite() []siteGroup {
	idx := map[string]*siteGroup{}
	get := func(root string) *siteGroup {
		g, ok := idx[root]
		if !ok {
			g = &siteGroup{WebRoot: root, Name: m.Names[root]}
			switch {
			case root == "":
				g.Name = "Every site" // a check that could not run anywhere
			case g.Name == "":
				g.Name = root
			}
			idx[root] = g
		}
		return g
	}
	for _, f := range m.New {
		g := get(f.Site)
		g.Findings = append(g.Findings, f)
	}
	for _, e := range m.NewErrors {
		g := get(e.Site)
		g.Errors = append(g.Errors, e)
	}
	out := make([]siteGroup, 0, len(idx))
	for _, g := range idx {
		findings.Sort(g.Findings)
		out = append(out, *g)
	}
	// Most severe site first.
	sort.Slice(out, func(i, j int) bool {
		a, b := maxSeverity(out[i].Findings), maxSeverity(out[j].Findings)
		if a != b {
			return a > b
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func maxSeverity(fs []findings.Finding) findings.Severity {
	max := findings.Severity(-1)
	for _, f := range fs {
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max
}

// countSummary returns e.g. "2 critical, 1 high".
func countSummary(fs []findings.Finding) string {
	counts := map[findings.Severity]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	var parts []string
	for sev := findings.Critical; sev >= findings.Info; sev-- {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	return strings.Join(parts, ", ")
}

// Headline is a one-line summary used as email subject and as the text of
// chat messages.
func (m Message) Headline() string {
	if m.Test {
		return fmt.Sprintf("%s: test notification", m.Server)
	}
	if u := m.Update; u != nil {
		switch {
		case u.Done:
			return fmt.Sprintf("%s: wpatrol updated from %s to %s", m.Server, u.Installed, u.Latest)
		case u.Failed != "":
			return fmt.Sprintf("%s: automatic update to wpatrol %s failed", m.Server, u.Latest)
		}
		return fmt.Sprintf("%s: wpatrol %s available (installed %s)", m.Server, u.Latest, u.Installed)
	}
	if s := m.Summary; s != nil {
		h := fmt.Sprintf("%s: %s summary · ", m.Server, s.Period)
		if len(s.Open) == 0 {
			h += "no open problems"
		} else {
			h += fmt.Sprintf("%d open problem(s): %s", len(s.Open), countSummary(s.Open))
		}
		if _, available := s.UpdateLine(m.Version); available {
			h += " · update " + s.Latest + " available"
		}
		return h
	}
	var parts []string
	if len(m.New) > 0 {
		parts = append(parts, fmt.Sprintf("%d new finding(s): %s", len(m.New), countSummary(m.New)))
	}
	if len(m.NewErrors) > 0 {
		parts = append(parts, fmt.Sprintf("%d check(s) could not run", len(m.NewErrors)))
	}
	if m.Resolved > 0 {
		parts = append(parts, fmt.Sprintf("%d resolved", m.Resolved))
	}
	return fmt.Sprintf("%s: %s", m.Server, strings.Join(parts, "; "))
}

var severityEmoji = map[findings.Severity]string{
	findings.Critical: "🔴",
	findings.High:     "🟠",
	findings.Medium:   "🟡",
	findings.Low:      "🔵",
	findings.Info:     "⚪",
}

// signature names the sender: version, server and level.
func (m Message) signature(sep string) string {
	out := "wpatrol " + m.Version + sep + m.Server
	if m.Level > 0 {
		out += sep + "level " + strconv.Itoa(m.Level)
	}
	return out
}

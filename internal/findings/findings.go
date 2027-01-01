// Package findings defines what a check reports: findings (problems found)
// and check errors (checks that could not run, which reduce coverage).
package findings

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity ranks how urgent a finding is.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity converts a name such as "high" into a Severity.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (use one of: %s)", name, strings.Join(severityNames, ", "))
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	v, err := ParseSeverity(name)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is a single problem detected on a site.
type Finding struct {
	Severity Severity `json:"severity"`
	// Check is the ID of the check that produced the finding, e.g. "core-integrity".
	Check string `json:"check"`
	// Site is the web root of the affected installation.
	Site string `json:"site"`
	// Path is the affected file, when there is one.
	Path string `json:"path,omitempty"`
	// Message is a one-line, human-readable description.
	Message string `json:"message"`
	// Category is what the finding is about; it decides, with the
	// severity, the level at which it is shown.
	Category Category `json:"category,omitempty"`
	// ID is the identity of the problem (see Identity), set when the
	// checks have run.
	ID string `json:"id,omitempty"`
	// Key tells the problem from the others of the same check, site and
	// path: a plugin, a constant, a login. It must not change while the
	// problem stays the same, so no counts, sizes or versions, and it must
	// change when there is something new to look at.
	Key string `json:"-"`
	Details
}

// Details says in separate fields what a message says in one line. Texts
// can contain names chosen by others (plugins, files): outputs escape them,
// as they do with messages.
type Details struct {
	// Title is what to do or what is wrong, in a few words, with no path
	// and no address.
	Title string `json:"title,omitempty"`
	// Reason is why it matters, Fix what to do.
	Reason string `json:"reason,omitempty"`
	Fix    string `json:"fix,omitempty"`
	// Command fixes the problem as it is, when there is such a command.
	Command string `json:"command,omitempty"`
	// URL is the advisory of a vulnerability.
	URL string `json:"url,omitempty"`
	// Component is the software concerned: "plugin/<slug>", "theme/<slug>"
	// or "core/wordpress".
	Component string `json:"component,omitempty"`
	// Installed is its version, FixedIn the one that fixes every known
	// vulnerability ("" = none, or unknown).
	Installed string `json:"installed,omitempty"`
	FixedIn   string `json:"fixed_in,omitempty"`
	// CVE and CVSS are those of the most severe vulnerability.
	CVE  string  `json:"cve,omitempty"`
	CVSS float64 `json:"cvss,omitempty"`
}

// CheckError records a check that could not run on a site. It is not a
// security problem, but the site was not fully checked.
type CheckError struct {
	Check   string `json:"check"`
	Site    string `json:"site"`
	Message string `json:"message"`
}

// Sort orders findings by severity (most severe first), then site and path.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Site != b.Site {
			return a.Site < b.Site
		}
		return a.Path < b.Path
	})
}

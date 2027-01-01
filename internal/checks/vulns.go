package checks

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/phpver"
	"github.com/encodia/wpatrol/internal/vulns"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// Vulnerabilities reports core, plugin and theme versions with known
// vulnerabilities, from the Wordfence Intelligence feed. The feed is
// downloaded once per run (at most once a day) and kept in the state
// directory.
type Vulnerabilities struct {
	source *vulns.Source
	once   sync.Once
	index  *vulns.Index
	err    error
}

// NewVulnerabilities returns the check, or nil when no API key is set.
func NewVulnerabilities(env *Env) *Vulnerabilities {
	if env == nil || env.WordfenceKey == "" {
		return nil
	}
	return &Vulnerabilities{source: FeedSource(env)}
}

// FeedSource is the vulnerability feed of env, cached in its state
// directory.
func FeedSource(env *Env) *vulns.Source {
	cache := ""
	if env.StateDir != "" {
		cache = filepath.Join(env.StateDir, "vulnerabilities.gob")
	}
	return &vulns.Source{
		URL: env.WordfenceFeedURL, APIKey: env.WordfenceKey, UserAgent: env.userAgent(), CacheFile: cache,
		HTTP: &http.Client{Timeout: 10 * time.Minute}, Background: env.FeedInBackground,
	}
}

func (c *Vulnerabilities) ID() string { return "vulnerabilities" }

// Prepare loads the feed once for all sites.
func (c *Vulnerabilities) Prepare(ctx context.Context) error {
	c.once.Do(func() { c.index, c.err = c.source.Load(ctx) })
	return c.err
}

func (c *Vulnerabilities) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if err := c.Prepare(ctx); err != nil {
		return nil, err
	}
	inv, invErr := vulns.Inventory(site)
	active := activeSoftware(ctx, site)

	var out []findings.Finding
	for _, sw := range inv {
		if sw.Version == "" {
			continue
		}
		found := c.index.Lookup(sw.Kind, sw.Slug, sw.Version)
		if len(found) == 0 {
			continue
		}
		f, link := describeVulns(sw, found)
		f.Check, f.Site = c.ID(), site.WebRoot
		if on, known := active.state(sw); known && !on {
			f.Message += " The " + sw.Kind + " is not active, but its files can still be reachable: update or delete it."
			f.Fix += " It is not active: if nobody needs it, delete it."
			if f.Severity > findings.Low {
				f.Severity--
			}
		}
		f.Message += " " + link
		out = append(out, f)
	}
	if invErr != nil {
		return out, fmt.Errorf("installed plugins and themes: %w", invErr)
	}
	return out, nil
}

// severityOf maps a CVSS score to a severity; without a score, medium.
func severityOf(v vulns.Vuln) findings.Severity {
	switch {
	case v.Informational:
		return findings.Low
	case v.Score >= 9:
		return findings.Critical
	case v.Score >= 7:
		return findings.High
	case v.Score >= 4 || v.Score == 0:
		return findings.Medium
	}
	return findings.Low
}

// describeVulns makes one finding for a piece of software: the worst
// vulnerability, how many there are, and the version that fixes them all.
// The link to the most severe one is returned apart, to go last.
func describeVulns(sw vulns.Software, list []vulns.Vuln) (findings.Finding, string) {
	sort.SliceStable(list, func(i, j int) bool {
		si, sj := severityOf(list[i]), severityOf(list[j])
		if si != sj {
			return si > sj
		}
		return list[i].Score > list[j].Score
	})
	worst := list[0]
	what := sw.Kind
	if sw.Kind == "core" {
		what = "WordPress"
	} else {
		what = fmt.Sprintf("%s %q (%s)", sw.Kind, sw.Name, sw.Slug)
	}
	var b strings.Builder
	if len(list) == 1 {
		fmt.Fprintf(&b, "%s %s has a known vulnerability: %s", what, sw.Version, worst.Title)
	} else {
		fmt.Fprintf(&b, "%s %s has %d known vulnerabilities, the most severe: %s", what, sw.Version, len(list), worst.Title)
	}
	var ids []string
	if worst.CVE != "" {
		ids = append(ids, worst.CVE)
	}
	if worst.Score > 0 {
		ids = append(ids, fmt.Sprintf("CVSS %.1f", worst.Score))
	}
	if len(ids) > 0 {
		b.WriteString(" (" + strings.Join(ids, ", ") + ")")
	}
	b.WriteString(". ")
	name := sw.Name
	if name == "" {
		name = sw.Slug
	}
	k := kind{key: sw.Kind + " " + sw.Slug, title: "Update %s to %s", reason: "It has a known vulnerability: " + worst.Title + "."}
	if len(list) > 1 {
		k.reason = fmt.Sprintf("It has %d known vulnerabilities, the most severe: %s.", len(list), worst.Title)
	}
	fix, ok := fixVersion(sw.Version, list)
	if ok {
		fmt.Fprintf(&b, "Update to %s or later.", fix)
		k = k.about(name, fix).fixedBy("Update it to " + fix + " or later.")
	} else {
		k.title = "Remove or replace %s: no fixed version"
		k = k.about(name).fixedBy("Remove or replace it: at least one vulnerability has no fixed version.")
		b.WriteString("No fixed version for at least one of them: remove or replace it.")
	}
	f := k.of(findings.Finding{Severity: severityOf(worst), Path: sw.Path, Message: b.String()})
	f.URL, f.CVE, f.CVSS = worst.URL(), worst.CVE, worst.Score
	f.Component, f.Installed, f.FixedIn = sw.Kind+"/"+sw.Slug, sw.Version, fix
	return f, worst.URL()
}

// fixVersion is the lowest version that fixes every vulnerability: for each
// one the lowest patched version above the installed one, then the
// highest of those. ok is false when one of them has no fix.
func fixVersion(installed string, list []vulns.Vuln) (string, bool) {
	need := ""
	for _, v := range list {
		best := ""
		for _, p := range v.Patched {
			if phpver.Compare(p, installed) > 0 && (best == "" || phpver.Compare(p, best) < 0) {
				best = p
			}
		}
		if best == "" {
			return "", false
		}
		if need == "" || phpver.Compare(best, need) > 0 {
			need = best
		}
	}
	return need, need != ""
}

// active is what the database says is active; known is false when it
// could not be read (or for multisite networks, where each site has its own
// list): then nothing counts as inactive.
type active struct {
	known   bool
	plugins map[string]bool
	themes  map[string]bool
}

func (a active) state(sw vulns.Software) (on, known bool) {
	if !a.known {
		return false, false
	}
	switch sw.Kind {
	case "plugin":
		key := sw.Slug
		if strings.HasSuffix(sw.Path, ".php") {
			key = filepath.Base(sw.Path)
		}
		return a.plugins[key], true
	case "theme":
		return a.themes[sw.Slug], true
	}
	return true, true
}

// activeSoftware reads active_plugins, template and stylesheet. Database
// problems are not reported here: admin-users reports them.
func activeSoftware(ctx context.Context, site discovery.Site) active {
	creds, err := wpdb.ReadCredentials(site)
	if err != nil || (creds.Multisite != nil && *creds.Multisite) {
		return active{}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	db, _, err := wpdb.Open(ctx, creds)
	if err != nil {
		return active{}
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SELECT option_name, option_value FROM `"+creds.Prefix+"options` WHERE option_name IN ('active_plugins', 'template', 'stylesheet')")
	if err != nil {
		return active{}
	}
	defer rows.Close()
	a := active{known: true, plugins: map[string]bool{}, themes: map[string]bool{}}
	seen := 0
	for rows.Next() {
		var name string
		var val sql.NullString
		if err := rows.Scan(&name, &val); err != nil {
			return active{}
		}
		seen++
		switch name {
		case "active_plugins":
			v, err := wpdb.Unserialize(val.String)
			m, ok := v.(map[string]any)
			if err != nil || !ok {
				return active{}
			}
			for _, p := range m {
				if s, ok := p.(string); ok {
					// "dir/main.php" counts for the directory; single files
					// by their name.
					if dir, _, found := strings.Cut(s, "/"); found {
						a.plugins[dir] = true
					} else {
						a.plugins[s] = true
					}
				}
			}
		default:
			a.themes[val.String] = true
		}
	}
	if rows.Err() != nil || seen == 0 {
		return active{}
	}
	return a
}

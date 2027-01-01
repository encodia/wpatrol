// Package checks contains the security checks run on each site.
//
// A check only reads files (and, in later versions, the database). It must
// never execute site code.
package checks

import (
	"context"
	"net/http"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/version"
	"github.com/encodia/wpatrol/internal/yara"
)

// Check is a single security check.
type Check interface {
	// ID is a short stable identifier, used in reports and configuration.
	ID() string
	// Run checks one site. A returned error means the check could not run;
	// it is reported as a coverage gap, not as a finding.
	Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error)
}

// Env holds what checks share during a run.
type Env struct {
	HTTP *http.Client
	// WordPressAPI is the base URL of api.wordpress.org (overridden in tests).
	WordPressAPI string
	// WordPressDownloads serves plugin checksums and theme packages
	// (downloads.wordpress.org; overridden in tests).
	WordPressDownloads string
	// StateDir is where checks may keep caches between runs ("" = none).
	StateDir string
	// WordfenceKey enables the vulnerabilities check; WordfenceFeedURL
	// replaces the feed address (tests).
	WordfenceKey, WordfenceFeedURL string
	// FeedInBackground is set when the hourly feed refresh is scheduled:
	// scans then use the copy they have instead of downloading.
	FeedInBackground bool
	// HTTPChecks enables the http check; HTTPConnectTo sends its requests
	// to this address instead of the one in DNS.
	HTTPChecks    bool
	HTTPConnectTo string
	// HTTPProbes adds the requests that look like an attack: xmlrpc.php
	// and the enumeration of users.
	HTTPProbes bool
	// hosts shares the addresses of the sites among checks.
	hosts *siteHosts
	// MalwareRules are YARA rules that content-malware adds to its
	// signatures (nil: none). MalwareRulesErr is why the configured rules
	// could not be loaded: every site reports it as not fully checked.
	MalwareRules    *yara.Rules
	MalwareRulesErr error
}

// NewEnv returns an Env with production defaults.
func NewEnv() *Env {
	return &Env{
		HTTP:               &http.Client{Timeout: 30 * time.Second},
		WordPressAPI:       "https://api.wordpress.org",
		WordPressDownloads: "https://downloads.wordpress.org",
		hosts:              &siteHosts{},
	}
}

func (e *Env) userAgent() string {
	return "wpatrol/" + version.Version + " (+https://github.com/encodia/wpatrol)"
}

// Default returns the checks run by `wpatrol scan`, in order.
func Default(env *Env) []Check {
	core := NewCoreIntegrity(env)
	plugins := NewPluginIntegrity(env)
	plugins.core = core // one download of the core checksums
	list := []Check{
		core,
		NewUploadsPHP(env),
		NewContentMalware(env),
		plugins,
		NewOutdated(env),
		SensitiveFiles{},
		&Permissions{},
		&Hardening{},
		NewAdminUsers(env),
		NewDatabase(env),
		NewDBHealth(env),
	}
	// Known vulnerabilities need a Wordfence Intelligence API key.
	if v := NewVulnerabilities(env); v != nil {
		list = append(list, v)
	}
	// Last: it reviews what the others found.
	if h := NewHTTPCheck(env); h != nil {
		list = append(list, h)
	}
	return list
}

// Report is the outcome of running checks on a set of sites.
type Report struct {
	Sites    []discovery.Site      `json:"sites"`
	Skipped  []discovery.Skipped   `json:"skipped,omitempty"`
	Findings []findings.Finding    `json:"findings"`
	Errors   []findings.CheckError `json:"errors,omitempty"`
	Checks   []string              `json:"checks"`
	// Ignored counts findings dropped by the configured ignore patterns.
	Ignored int `json:"ignored,omitempty"`
	// Excluded lists the checks not run on a site because of the
	// configuration (skip).
	Excluded []Exclusion `json:"excluded,omitempty"`
	// Level is the level the findings were filtered at (0: none), and
	// BelowLevel counts the findings it hides.
	Level      int `json:"level,omitempty"`
	BelowLevel int `json:"below_level,omitempty"`
	// MinSeverity is the lowest severity shown by scan --severity ("":
	// all), and BelowSeverity counts the findings it hides. Only the
	// output of the scan is filtered: notifications and events are not.
	MinSeverity   string `json:"min_severity,omitempty"`
	BelowSeverity int    `json:"below_severity,omitempty"`
	// Timings is how long each check took on each site (Site "": the
	// preparation shared by every site), for scan --timings.
	Timings []Timing `json:"-"`
}

// Timing is how long a check took on a site.
type Timing struct {
	Check    string
	Site     string
	Duration time.Duration
}

// Preparer is a check that needs something shared by all sites (a feed to
// download). When Prepare fails the check does not run, and the failure is
// reported once with an empty Site ("every site") instead of once per site.
type Preparer interface {
	Prepare(ctx context.Context) error
}

// Run executes every check on every site.
func Run(ctx context.Context, res discovery.Result, checks []Check) Report {
	return RunWith(ctx, res, checks, nil)
}

// RunWith executes every check on every site, except the exclusions of
// skips.
func RunWith(ctx context.Context, res discovery.Result, checks []Check, skips *Skips) Report {
	rep := Report{Sites: res.Sites, Skipped: res.Skipped, Findings: []findings.Finding{}}
	var ready []Check
	for _, c := range checks {
		rep.Checks = append(rep.Checks, c.ID())
		if u, ok := c.(SitesUser); ok {
			u.UseSites(res.Sites)
		}
		if p, ok := c.(Preparer); ok && len(res.Sites) > 0 {
			start := time.Now()
			err := p.Prepare(ctx)
			rep.Timings = append(rep.Timings, Timing{Check: c.ID(), Duration: time.Since(start)})
			if err != nil {
				rep.Errors = append(rep.Errors, findings.CheckError{Check: c.ID(), Message: err.Error()})
				continue
			}
		}
		ready = append(ready, c)
	}
	for _, site := range res.Sites {
		var siteFindings []findings.Finding
		for _, c := range ready {
			if reason, skip := skips.Skip(c.ID(), site); skip {
				rep.Excluded = append(rep.Excluded, Exclusion{Check: c.ID(), Site: site.WebRoot, Reason: reason})
				continue
			}
			var fs []findings.Finding
			var err error
			start := time.Now()
			if r, ok := c.(Reviewer); ok {
				siteFindings, err = r.Review(ctx, site, siteFindings)
			} else {
				fs, err = c.Run(ctx, site)
			}
			rep.Timings = append(rep.Timings, Timing{Check: c.ID(), Site: site.WebRoot, Duration: time.Since(start)})
			if err != nil {
				rep.Errors = append(rep.Errors, findings.CheckError{Check: c.ID(), Site: site.WebRoot, Message: err.Error()})
			}
			siteFindings = append(siteFindings, fs...)
		}
		rep.Findings = append(rep.Findings, siteFindings...)
	}
	// Checks with something to persist (caches) save it now.
	for _, c := range checks {
		if cl, ok := c.(interface{ Close() error }); ok {
			cl.Close()
		}
	}
	Categorize(rep.Findings)
	findings.Identify(rep.Findings)
	findings.Sort(rep.Findings)
	return rep
}

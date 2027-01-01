package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/outdated"
	"github.com/encodia/wpatrol/internal/phpver"
	"github.com/encodia/wpatrol/internal/vulns"
)

// Outdated reports software that no longer gets fixes, even without a
// known vulnerability yet: WordPress releases with security fixes not
// installed, plugins closed on wordpress.org (often for a security issue
// never fixed), plugins and themes abandoned by their authors, PHP versions
// past their end of life. Available updates are listed for information.
type Outdated struct {
	api      *outdated.API
	poolRoot string
	once     sync.Once
	pools    []outdated.Pool
	now      func() time.Time
}

// NewOutdated returns the check; answers of api.wordpress.org are cached in
// the state directory.
func NewOutdated(env *Env) *Outdated {
	c := &Outdated{api: &outdated.API{UserAgent: "wpatrol"}, now: time.Now}
	if env != nil {
		c.api.BaseURL, c.api.HTTP, c.api.UserAgent = env.WordPressAPI, env.HTTP, env.userAgent()
		if env.StateDir != "" {
			c.api.CacheDir = filepath.Join(env.StateDir, "wporg-info")
		}
	}
	return c
}

func (c *Outdated) ID() string { return "outdated" }

// abandonedAfter is how long without updates makes a plugin or theme
// abandoned.
const abandonedAfter = 2 * 365 * 24 * time.Hour

// phpWarnBefore is how early the end of a PHP branch is announced.
const phpWarnBefore = 90 * 24 * time.Hour

func (c *Outdated) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	c.once.Do(func() { c.pools = outdated.Pools(c.poolRoot) })
	add := func(sev findings.Severity, k kind, path, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Path: path, Message: msg})
	}
	addSoftware := func(sev findings.Severity, k kind, sw vulns.Software, msg string) findings.Finding {
		f := add(sev, k.about(sw.Name), sw.Path, msg)
		f.Component, f.Installed = sw.Kind+"/"+sw.Slug, sw.Version
		return f
	}
	var out []findings.Finding
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	inv, err := vulns.Inventory(site)
	keep(err)

	// Plugins and themes: ask wordpress.org, a few at a time.
	type result struct {
		sw   vulns.Software
		info outdated.Info
		err  error
	}
	var items []vulns.Software
	for _, sw := range inv {
		if sw.Kind == "plugin" || sw.Kind == "theme" {
			items = append(items, sw)
		}
	}
	results := make([]result, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, sw := range items {
		wg.Add(1)
		go func(i int, sw vulns.Software) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var info outdated.Info
			var err error
			if sw.Kind == "plugin" {
				info, err = c.api.PluginInfo(ctx, sw.Slug)
			} else {
				info, err = c.api.ThemeInfo(ctx, sw.Slug)
			}
			results[i] = result{sw, info, err}
		}(i, sw)
	}
	wg.Wait()

	now := c.now()
	var updates []string
	for _, r := range results {
		if r.err != nil {
			keep(r.err)
			continue
		}
		sw, info := r.sw, r.info
		label := fmt.Sprintf("%s %q (%s)", sw.Kind, sw.Name, sw.Slug)
		switch {
		case !info.Found:
			// Premium or custom: wordpress.org does not know it.
		case info.Closed:
			sev := findings.Medium
			if info.Reason == "security-issue" {
				sev = findings.High
			}
			reason := info.ReasonText
			if reason == "" {
				reason = info.Reason
			}
			out = append(out, addSoftware(sev, pluginClosed, sw, fmt.Sprintf("%s was closed on wordpress.org on %s (reason: %s): it gets no more updates, not even for security. Remove or replace it",
				label, info.ClosedDate, reason)))
		default:
			if !info.LastUpdated.IsZero() && now.Sub(info.LastUpdated) > abandonedAfter {
				out = append(out, addSoftware(findings.Low, pluginOld, sw, fmt.Sprintf("%s has not been updated by its author since %s: abandoned software does not get security fixes, consider replacing it",
					label, info.LastUpdated.Format("2006-01-02"))))
			}
			if sw.Version != "" && info.Version != "" && phpver.Compare(sw.Version, info.Version) < 0 {
				updates = append(updates, fmt.Sprintf("%s %s → %s", sw.Slug, sw.Version, info.Version))
			}
		}
	}

	// WordPress itself.
	if site.Version != "" {
		status, latest, err := c.api.CoreStatus(ctx, site.Version)
		keep(err)
		switch status {
		case "insecure":
			to := "the latest release of its branch"
			if latest != "" {
				to = latest
			}
			out = append(out, add(findings.High, coreInsecure.fixedBy("Update WordPress to "+to+"."), site.CoreDir, fmt.Sprintf("WordPress %s has security fixes that are not installed: update to %s", site.Version, to)))
		case "outdated":
			out = append(out, add(findings.Low, coreBranch, site.CoreDir, fmt.Sprintf("WordPress %s is the last release of an older branch: it gets security fixes, but newer versions are available", site.Version)))
		}
	}

	// PHP.
	for _, v := range outdated.SitePHP(c.pools, site) {
		end, ok := outdated.PHPEnd(v)
		switch {
		case !ok:
		case now.After(end):
			out = append(out, add(findings.Medium, phpEnded.about(v).plus(v), site.WebRoot, fmt.Sprintf("PHP %s, which runs this site, has not received security fixes since %s: move the site to a supported version", v, end.Format("2006-01-02"))))
		case end.Sub(now) < phpWarnBefore:
			out = append(out, add(findings.Low, phpEnding.about(v).plus(v), site.WebRoot, fmt.Sprintf("PHP %s, which runs this site, stops receiving security fixes on %s: plan the move to a newer version", v, end.Format("2006-01-02"))))
		}
	}

	if len(updates) > 0 {
		sort.Strings(updates)
		n := len(updates)
		if n > 10 {
			updates = append(updates[:10:10], fmt.Sprintf("and %d more", n-10))
		}
		out = append(out, add(findings.Info, updatesReady, "", fmt.Sprintf("%d plugin and theme update(s) available: %s", n, strings.Join(updates, "; "))))
	}
	if firstErr != nil {
		return out, fmt.Errorf("release information not complete: %w", firstErr)
	}
	return out, nil
}

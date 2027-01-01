package checks

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/dbscan"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// Database looks in the database of each site for what an attack can
// change without touching files: the site addresses (siteurl and home,
// compared with an approved reference), code injected into options and
// posts, and active plugins pointing outside the plugins directory.
type Database struct {
	store *dbscan.URLStore
	cron  *dbscan.CronStore
	err   error
}

// NewDatabase returns the check, keeping approved addresses in
// env.StateDir.
func NewDatabase(env *Env) *Database {
	dir := ""
	if env != nil {
		dir = env.StateDir
	}
	s, err := dbscan.OpenURLStore(dir)
	cron, cerr := dbscan.OpenCronStore(dir)
	if err == nil {
		err = cerr
	}
	return &Database{store: s, cron: cron, err: err}
}

func (c *Database) ID() string { return "database" }

// Close saves the addresses and hooks recorded by first checks.
func (c *Database) Close() error {
	if c.store == nil || c.cron == nil {
		return nil
	}
	if err := c.store.Save(); err != nil {
		return err
	}
	return c.cron.Save()
}

// siteDB is an open, read-only connection to the database of a site.
type siteDB struct {
	db        *sql.DB
	creds     wpdb.Credentials
	multisite bool
	blogs     []admins.Blog
}

func openSiteDB(ctx context.Context, site discovery.Site) (*siteDB, error) {
	creds, err := wpdb.ReadCredentials(site)
	if err != nil {
		return nil, fmt.Errorf("database settings: %w", err)
	}
	db, addr, err := wpdb.Open(ctx, creds)
	if err != nil {
		return nil, err
	}
	multisite, blogs, err := admins.Blogs(ctx, db, creds)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("database at %s: %w", addr, err)
	}
	return &siteDB{db: db, creds: creds, multisite: multisite, blogs: blogs}, nil
}

// SiteURLs reads the addresses of a site, for approvals.
func SiteURLs(ctx context.Context, site discovery.Site) (map[string]string, error) {
	sdb, err := openSiteDB(ctx, site)
	if err != nil {
		return nil, err
	}
	defer sdb.db.Close()
	return dbscan.SiteURLs(ctx, sdb.db, sdb.blogs)
}

// URLChange is an address that is not the approved one. Key tells it from
// the others of the site (findings.Finding).
type URLChange struct{ Key, Message string }

// URLChanges compares addresses with the approved ones, most important
// first: home (where visitors go) before siteurl.
func URLChanges(approved, current map[string]string, names map[int64]string) []URLChange {
	var out []URLChange
	keys := make([]string, 0, len(current))
	for k := range current {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		old, ok := approved[k]
		if !ok || old == current[k] {
			continue
		}
		blog, name, _ := strings.Cut(k, "/")
		what := map[string]string{"home": "home address (where visitors go)", "siteurl": "WordPress address (siteurl)"}[name]
		where := ""
		if n, ok := names[parseInt(blog)]; ok && len(names) > 1 {
			where = fmt.Sprintf(" of site %s (%s)", blog, n)
		}
		out = append(out, URLChange{
			Key:     fmt.Sprintf("%s from %s to %s", k, old, current[k]),
			Message: fmt.Sprintf("%s%s changed from %s to %s", what, where, old, current[k]),
		})
	}
	return out
}

func parseInt(s string) int64 {
	var n int64
	fmt.Sscan(s, &n)
	return n
}

func (c *Database) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if c.err != nil {
		return nil, fmt.Errorf("cannot read the approved references: %w", c.err)
	}
	sdb, err := openSiteDB(ctx, site)
	if err != nil {
		return nil, err
	}
	defer sdb.db.Close()
	add := func(sev findings.Severity, k kind, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Message: msg})
	}
	names := map[int64]string{}
	for _, b := range sdb.blogs {
		names[b.ID] = b.Name
	}
	var out []findings.Finding

	// Site addresses: a redirect to the attacker's site is one change away.
	urls, err := dbscan.SiteURLs(ctx, sdb.db, sdb.blogs)
	if err != nil {
		return out, err
	}
	siteKey := admins.Key(site)
	if rec, ok := c.store.Get(siteKey); !ok {
		c.store.Set(siteKey, dbscan.URLRecord{URLs: urls, ApprovedAt: time.Now()})
	} else {
		for _, ch := range URLChanges(rec.URLs, urls, names) {
			out = append(out, add(findings.High, dbAddress.plus(ch.Key).fixedBy(approveFix(site.Name, "restore the address and "+treatAsAttack)), ch.Message+" (approve with: wpatrol approve "+site.Name+")"))
		}
	}

	// Code injected into options and posts.
	items, err := dbscan.ScanContent(ctx, sdb.db, sdb.blogs, sdb.multisite, matchSignature)
	if err != nil {
		return out, fmt.Errorf("options and posts: %w", err)
	}
	var injected []findings.Finding
	for _, it := range items {
		injected = append(injected, add(it.Severity, dbCode.plus(it.Where+" "+it.What+" "+it.Excerpt).because(sentence(it.What)+" in the content or the options of the site."), fmt.Sprintf("%s in the database, %s: %s", it.What, it.Where, it.Excerpt)))
	}
	findings.Sort(injected)
	out = append(out, capFindings(injected, add(findings.High, noKind, ""), "more database rows with injected code")...)

	// Active plugins: an entry outside the plugins directory runs any file.
	active, err := dbscan.ActivePlugins(ctx, sdb.db, sdb.creds, sdb.blogs, sdb.multisite)
	if err != nil {
		return out, fmt.Errorf("active plugins: %w", err)
	}
	for _, e := range active {
		switch {
		case strings.Contains(e, "..") || strings.HasPrefix(e, "/") || strings.Contains(e, "\\") || !strings.HasSuffix(strings.ToLower(e), ".php"):
			out = append(out, add(findings.High, dbPluginPath.plus(e), fmt.Sprintf("active plugin entry %q points outside the plugins directory: WordPress loads that file on every request", e)))
		case site.ContentDir != "":
			if _, err := os.Stat(filepath.Join(site.ContentDir, "plugins", filepath.FromSlash(e))); os.IsNotExist(err) {
				out = append(out, add(findings.Low, dbPluginGone.plus(e), fmt.Sprintf("active plugin %q not found on disk: a leftover in the database (deactivate it from the dashboard, or with WP-CLI)", e)))
			}
		}
	}

	// Scheduled events: the first scan records the hooks as the reference.
	var approved []string
	rec, known := c.cron.Get(siteKey)
	if known {
		approved = append([]string{}, rec.Hooks...)
	}
	hooks, cronFindings, err := reviewCron(ctx, site, sdb, approved)
	out = append(out, cronFindings...)
	if err != nil {
		return out, fmt.Errorf("scheduled events: %w", err)
	}
	if !known {
		c.cron.Set(siteKey, dbscan.CronRecord{Hooks: hooks, ApprovedAt: time.Now()})
	}
	return out, nil
}

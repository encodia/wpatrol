package checks

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/dbhealth"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// DBHealth measures the database of each site and compares it with its own
// history (no fixed thresholds for growth: a number normal for a shop is
// unusual for a blog), and reports what slows a site down.
type DBHealth struct {
	stateDir string
	now      func() time.Time
}

// NewDBHealth returns the check; the history is kept in env.StateDir.
func NewDBHealth(env *Env) *DBHealth {
	return &DBHealth{stateDir: env.StateDir, now: time.Now}
}

func (*DBHealth) ID() string { return "db-health" }

// Minimum growths in a day for the security signs, and the limits of the
// health findings.
const (
	minUserGrowth   = 50
	minPostGrowth   = 50
	minOptionGrowth = 500
	minTableGrowth  = 100 << 20
	autoloadLimit   = 800_000 // the limit of WordPress's Site Health
	transientsLimit = 1_000
	actionsLimit    = 100_000
	revisionsLimit  = 10_000
	orphansLimit    = 10_000
	orphansInterval = 7 * 24 * time.Hour
)

func (c *DBHealth) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	sdb, err := openSiteDB(ctx, site)
	if err != nil {
		return nil, err
	}
	defer sdb.db.Close()
	var blogs []dbhealth.BlogTables
	for _, b := range sdb.blogs {
		blogs = append(blogs, dbhealth.BlogTables{ID: b.ID, Prefix: b.Prefix})
	}
	m, err := dbhealth.Measure(ctx, sdb.db, sdb.creds.Prefix, sdb.creds.UserTable, blogs)
	if err != nil {
		return nil, err
	}

	path := ""
	hist := &dbhealth.History{}
	if c.stateDir != "" {
		path = dbhealth.Path(c.stateDir, admins.Key(site))
		if hist, err = dbhealth.Load(path); err != nil {
			hist = &dbhealth.History{} // a broken history only restarts learning
		}
	}
	now := c.now()
	today := now.Format("2006-01-02")
	day, _ := time.ParseInLocation("2006-01-02", today, time.UTC)
	previous := hist.Before(today)

	sample := dbhealth.Sample{Day: today, Counts: map[string]int64{"users": m.Users}}
	for id, b := range m.Blogs {
		k := strconv.FormatInt(id, 10)
		sample.Counts[k+"/posts"] = b.Published()
		sample.Counts[k+"/options"] = b.Options
	}
	for name, t := range m.Tables {
		sample.Counts["size/"+name] = t.Bytes
	}

	var out []findings.Finding
	add := func(sev findings.Severity, k kind, msg string) {
		out = append(out, k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Message: msg}))
	}
	where := func(id int64) string {
		if !sdb.multisite {
			return ""
		}
		for _, b := range sdb.blogs {
			if b.ID == id {
				return fmt.Sprintf(" of site %d (%s)", id, b.Name)
			}
		}
		return fmt.Sprintf(" of site %d", id)
	}
	// The day is part of the key: a growth is notified once a day while it
	// continues, not at every scan. Messages too carry only what stays the
	// same during the day.
	growth := func(k kind, key string, min int64, what, hint string) {
		g, ok := dbhealth.Unusual(previous, key, sample.Counts[key], min, day)
		if !ok {
			return
		}
		usual := "usually none more in a day"
		if g.Usual > 0 {
			usual = "usually up to " + thousands(g.Usual) + " more per day"
		}
		add(findings.Medium, k.plus(key+" "+today), fmt.Sprintf("unusual growth of %s on %s: %s at the end of the previous day, %s. %s",
			what, today, thousands(g.Baseline), usual, hint))
	}
	growth(growthUsers, "users", minUserGrowth, "users", "Mass registrations are usually spam bots: check the newest users, and turn off \"Anyone can register\" if the site does not need it")
	ids := make([]int64, 0, len(m.Blogs))
	for id := range m.Blogs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		k := strconv.FormatInt(id, 10)
		growth(growthPosts, k+"/posts", minPostGrowth, "published posts and pages"+where(id), "SEO spam creates posts by the thousand: check the newest ones")
		growth(growthOptions, k+"/options", minOptionGrowth, "options"+where(id), "Malware and faulty plugins store data in options: check the newest ones (highest option_id)")
	}
	tables := make([]string, 0, len(m.Tables))
	for name := range m.Tables {
		tables = append(tables, name)
	}
	sort.Strings(tables)
	for _, name := range tables {
		key := "size/" + name
		if g, ok := dbhealth.Unusual(previous, key, sample.Counts[key], minTableGrowth, day); ok {
			add(findings.Info, growthTable.plus(key+" "+today).about(name), fmt.Sprintf("table %s grew unusually on %s: %s at the end of the previous day, usually up to %s more per day",
				name, today, megabytes(g.Baseline), megabytes(g.Usual)))
		}
	}

	// Health: what slows the site down, with the remedy.
	for _, id := range ids {
		b, w := m.Blogs[id], where(id)
		if b.AutoloadBytes > autoloadLimit {
			var names []string
			for _, o := range b.LargestAutoload {
				names = append(names, o.Name)
			}
			add(findings.Low, healthAutoload.plus(strconv.FormatInt(id, 10)), fmt.Sprintf("autoloaded options%s take %s, loaded on every page (WordPress recommends under 800 KB); the largest: %s. Set autoload to off for the ones not needed everywhere, or remove the options of plugins no longer installed",
				w, sizeBucket(b.AutoloadBytes), strings.Join(names, ", ")))
		}
		if b.ExpiredTransients > transientsLimit {
			add(findings.Low, healthTransi.plus(strconv.FormatInt(id, 10)), fmt.Sprintf("%s expired transients%s left in the options: WordPress removes them only when they are read. Delete them (wp transient delete --expired) and check that WP-Cron runs",
				countBucket(b.ExpiredTransients), w))
		}
		if b.Actions != nil {
			done := b.Actions["complete"] + b.Actions["failed"] + b.Actions["canceled"]
			if done > actionsLimit {
				add(findings.Low, healthActions.plus(strconv.FormatInt(id, 10)), fmt.Sprintf("%s completed, failed or canceled actions in the Action Scheduler queue%s (WooCommerce and other plugins): they slow down every queue run. Delete the old ones (WooCommerce → Status → Scheduled Actions, or wp action-scheduler clean) and shorten the retention (action_scheduler_retention_period)",
					countBucket(done), w))
			}
		}
		var revisions int64
		for k, n := range b.Posts {
			if strings.HasPrefix(k, "revision/") {
				revisions += n
			}
		}
		if revisions > revisionsLimit && revisions > 3*b.Published() {
			add(findings.Low, healthRevs.plus(strconv.FormatInt(id, 10)), fmt.Sprintf("%s revisions%s, more than three per published post or page: limit them with define('WP_POST_REVISIONS', 10) and delete the old ones (wp post delete $(wp post list --post_type=revision --format=ids))",
				countBucket(revisions), w))
		}
	}

	// Orphaned metadata: a slower query, once a week.
	if now.Sub(hist.OrphansChecked) > orphansInterval {
		if orphans, err := dbhealth.Orphans(ctx, sdb.db, blogs, m.Tables); err == nil {
			hist.Orphans, hist.OrphansChecked = orphans, now
		}
	}
	keys := make([]string, 0, len(hist.Orphans))
	for k := range hist.Orphans {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if n := hist.Orphans[k]; n > orphansLimit {
			blog, table, _ := strings.Cut(k, "/")
			id, _ := strconv.ParseInt(blog, 10, 64)
			add(findings.Low, healthOrphans.plus(k), fmt.Sprintf("%s rows of %s%s belong to deleted content (orphans): delete them with a database cleanup plugin or a query, after a backup",
				countBucket(n), table, where(id)))
		}
	}

	hist.Record(sample, now)
	if path != "" {
		if err := hist.Save(path); err != nil {
			return out, fmt.Errorf("saving the history: %w", err)
		}
	}
	return out, nil
}

// thousands writes 12345 as 12,345.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func megabytes(n int64) string {
	return fmt.Sprintf("%s MB", thousands(n>>20))
}

// countBucket and sizeBucket give an order of magnitude, which changes
// rarely: exact numbers would make a new finding at every scan.
func countBucket(n int64) string {
	b := int64(1000)
	for b*10 <= n {
		b *= 10
	}
	return "more than " + thousands(b)
}

func sizeBucket(n int64) string {
	for _, mb := range []int64{100, 50, 20, 10, 5, 2, 1} {
		if n > mb<<20 {
			return fmt.Sprintf("more than %d MB", mb)
		}
	}
	return "more than 800 KB"
}

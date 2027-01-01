package checks

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/encodia/wpatrol/internal/dbscan"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// Scheduled events (WP-Cron) can bring malware back after a cleanup: a
// hook that downloads it again, run every hour. The hooks of plugins and
// themes are not declared anywhere, so wpatrol does not judge them; it
// looks for the code that handles a hook where plugins do not live:
//
//   - in uploads or among the files of the content directory (where only
//     drop-ins belong): high, always;
//   - in a mu-plugin or a drop-in: medium, for hooks not in the approved
//     reference (the first scan records the current ones).
//
// Hooks found nowhere do nothing (their plugin is gone) and are not
// reported. The arguments of the events are searched for injected code.

// dropIns are the files WordPress loads from the content directory.
var dropIns = map[string]bool{
	"advanced-cache.php": true, "object-cache.php": true, "db.php": true, "db-error.php": true,
	"install.php": true, "maintenance.php": true, "php-error.php": true, "fatal-error-handler.php": true,
	"sunrise.php": true, "blog-deleted.php": true, "blog-inactive.php": true, "blog-suspended.php": true,
}

// hookPlace is where code mentioning a hook was found.
type hookPlace struct {
	path    string
	trusted bool // mu-plugin or drop-in: reported only when new
}

// locateHooks searches the PHP files of mu-plugins, uploads and the
// content directory itself for the hook names.
func locateHooks(ctx context.Context, content string, hooks []string) (map[string][]hookPlace, error) {
	out := map[string][]hookPlace{}
	var names [][]byte
	for _, h := range hooks {
		if len(h) >= 4 { // shorter names would match anything
			names = append(names, []byte(h))
		}
	}
	if content == "" || len(names) == 0 {
		return out, nil
	}
	search := func(path string, trusted bool) {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		data, err := readHeadTail(path, info.Size())
		if err != nil {
			return
		}
		for _, n := range names {
			if bytes.Contains(data, n) {
				out[string(n)] = append(out[string(n)], hookPlace{path, trusted})
			}
		}
	}
	// The content directory itself: drop-ins (trusted) and anything else.
	entries, _ := os.ReadDir(content)
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if e.Type().IsRegular() && isPHP(name) && name != "index.php" {
			search(filepath.Join(content, e.Name()), dropIns[name])
		}
	}
	for _, sub := range []struct {
		dir     string
		trusted bool
	}{{"mu-plugins", true}, {"uploads", false}} {
		root := resolveDir(filepath.Join(content, sub.dir))
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				if skipContentDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() && isPHP(strings.ToLower(d.Name())) {
				search(path, sub.trusted)
			}
			return nil
		})
	}
	return out, ctx.Err()
}

func cronKey(blog int64, hook string) string {
	return strconv.FormatInt(blog, 10) + "/" + hook
}

// reviewCron returns the scheduled hooks of a site ("blog/hook") and what
// is wrong with them. approved is the reference, nil on the first scan.
func reviewCron(ctx context.Context, site discovery.Site, sdb *siteDB, approved []string) ([]string, []findings.Finding, error) {
	evs, err := dbscan.Cron(ctx, sdb.db, sdb.blogs)
	if err != nil {
		return nil, nil, err
	}
	add := func(sev findings.Severity, k kind, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: "database", Site: site.WebRoot, Message: msg})
	}
	known := map[string]bool{}
	for _, k := range approved {
		known[k] = true
	}
	var current []string
	var out []findings.Finding
	hooks := map[string]bool{}
	for _, ev := range evs {
		where := ""
		if sdb.multisite {
			where = fmt.Sprintf(" of site %d (%s)", ev.Blog.ID, ev.Blog.Name)
		}
		if inj, ok := dbscan.Scan(ev.Raw, matchSignature); ok {
			out = append(out, add(inj.Severity, cronCode.plus(fmt.Sprintf("%d %s %s", ev.Blog.ID, inj.What, inj.Excerpt)).because(sentence(inj.What)+" in the scheduled events."), fmt.Sprintf("%s in the scheduled events (cron)%s: %s", inj.What, where, inj.Excerpt)))
		}
		for _, h := range ev.Hooks {
			current = append(current, cronKey(ev.Blog.ID, h))
			hooks[h] = true
		}
	}
	names := make([]string, 0, len(hooks))
	for h := range hooks {
		names = append(names, h)
	}
	sort.Strings(names)
	places, err := locateHooks(ctx, site.ContentDir, names)
	if err != nil {
		return current, out, err
	}
	for _, h := range names {
		var untrusted, trusted []string
		for _, p := range places[h] {
			rel, _ := filepath.Rel(site.ContentDir, p.path)
			if p.trusted {
				trusted = append(trusted, rel)
			} else {
				untrusted = append(untrusted, rel)
			}
		}
		isNew := approved != nil
		for _, ev := range evs {
			if inList(ev.Hooks, h) && known[cronKey(ev.Blog.ID, h)] {
				isNew = false
			}
		}
		switch {
		case len(untrusted) > 0:
			out = append(out, add(findings.High, cronOutside.plus(h+" "+strings.Join(untrusted, ",")).about(h), fmt.Sprintf("scheduled event %q is handled by code outside plugins and themes (%s): a way to reinstall malware after a cleanup",
				h, strings.Join(untrusted, ", "))))
		case len(trusted) > 0 && isNew:
			out = append(out, add(findings.Medium, cronNew.plus(h).about(h).fixedBy(approveFix(site.Name, treatAsAttack)), fmt.Sprintf("new scheduled event %q handled by %s: check that you know this code%s%s)",
				h, strings.Join(trusted, ", "), approveHintPrefix, site.Name)))
		}
	}
	sort.Strings(current)
	return current, out, nil
}

// approveHintPrefix starts the hint of findings waiting for approval.
const approveHintPrefix = " (approve with: wpatrol approve "

// ReviewCron is reviewCron with its own connection, for `wpatrol approve`.
func ReviewCron(ctx context.Context, site discovery.Site, approved []string) ([]string, []findings.Finding, error) {
	sdb, err := openSiteDB(ctx, site)
	if err != nil {
		return nil, nil, err
	}
	defer sdb.db.Close()
	return reviewCron(ctx, site, sdb, approved)
}

package checks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// Permissions checks how sites are isolated from each other and from the
// other users of the server. On a server with many sites the first one
// compromised reaches the others when permissions allow it: a configuration
// file readable by everyone gives away its database password, a directory
// writable by everyone takes any PHP file.
//
// Only file metadata is read. Access is judged as the kernel would: a file
// readable by "others" counts only if every directory above it can be
// entered by them too.
type Permissions struct {
	// owners maps a system user to the sites it owns.
	owners map[string][]string
	// configGroups maps the group of configuration files to the owners of
	// the sites whose configuration uses it.
	configGroups map[uint32]map[string]bool
}

func (c *Permissions) ID() string { return "permissions" }

// SitesUser is a check that needs to know every site of the run.
type SitesUser interface {
	UseSites(sites []discovery.Site)
}

// UseSites learns who owns which site, and the groups of configuration
// files, before the sites are checked one by one.
func (c *Permissions) UseSites(sites []discovery.Site) {
	c.owners = map[string][]string{}
	c.configGroups = map[uint32]map[string]bool{}
	for _, s := range sites {
		if s.Owner == "" {
			continue
		}
		c.owners[s.Owner] = append(c.owners[s.Owner], s.Name)
		for _, f := range s.ConfigFiles {
			if st, ok := statT(f); ok {
				if c.configGroups[st.Gid] == nil {
					c.configGroups[st.Gid] = map[string]bool{}
				}
				c.configGroups[st.Gid][s.Owner] = true
			}
		}
	}
}

func statT(path string) (*syscall.Stat_t, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return st, ok
}

// reachable tells whether the directories from dir up to / can be entered
// by others (who = 0o001) or by the members of group gid.
func reachable(dir string, gid uint32, byGroup bool) bool {
	for {
		st, ok := statT(dir)
		if !ok {
			return false
		}
		mode := uint32(st.Mode)
		switch {
		case byGroup && st.Gid == gid:
			if mode&0o010 == 0 && mode&0o001 == 0 {
				return false
			}
		case mode&0o001 == 0:
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return true
		}
		dir = parent
	}
}

func (c *Permissions) multiUser() bool { return len(c.owners) > 1 }

func (c *Permissions) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	add := func(sev findings.Severity, k kind, path, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Path: path, Message: msg})
	}
	var out []findings.Finding

	// Configuration files: they hold the database password.
	for _, f := range site.ConfigFiles {
		st, ok := statT(f)
		if !ok {
			continue
		}
		mode := uint32(st.Mode) & 0o777
		name := filepath.Base(f)
		fix := fmt.Sprintf("chmod 640 %s (600 if the web server reads it as the same user)", f)
		switch {
		case mode&0o004 != 0 && reachable(filepath.Dir(f), 0, false):
			sev, who := findings.Medium, "every user of the server"
			if c.multiUser() {
				sev, who = findings.High, "every user of the server, and so by the other sites"
			}
			out = append(out, add(sev, configAll.named(f).run("chmod 640", f), f, fmt.Sprintf("%s (permissions %04o) can be read by %s: it holds the database password. Fix: %s", name, mode, who, fix)))
		case mode&0o040 != 0 && len(c.configGroups[st.Gid]) > 1 && reachable(filepath.Dir(f), st.Gid, true):
			out = append(out, add(findings.High, configGroup.named(f), f, fmt.Sprintf("%s (permissions %04o) can be read by group %s, shared with the sites of other users: they can read the database password. Fix: chmod 600 %s if PHP runs as the owner of the file, otherwise give each site its own group",
				name, mode, groupName(st.Gid), f)))
		}
	}

	// Files and directories writable by everyone.
	ww, err := worldWritable(ctx, site)
	if len(ww.dirs) > 0 {
		out = append(out, listFinding(add, findings.High, ww.dirs, openDirectory, "chmod 755", "directory writable by every user of the server: anyone can add PHP files to the site. Fix: chmod 755")...)
	}
	if len(ww.php) > 0 {
		out = append(out, listFinding(add, findings.High, ww.php, openPHP, "chmod 644", "PHP file writable by every user of the server: anyone can change the code of the site. Fix: chmod 644")...)
	}
	if len(ww.other) > 0 {
		out = append(out, listFinding(add, findings.Medium, ww.other, openFile, "chmod 644", "file writable by every user of the server. Fix: chmod 644")...)
	}

	// Sites sharing a system user are not isolated from each other.
	if others := c.othersOf(site); len(others) > 0 {
		shown := others
		if len(shown) > 5 {
			shown = append(shown[:5:5], fmt.Sprintf("and %d more", len(others)-5))
		}
		out = append(out, add(findings.Low, sharedUser, site.WebRoot, fmt.Sprintf("runs as system user %s like %d other site(s) (%s): a compromise of one exposes the others. Give each site its own user if they belong to different customers or purposes",
			site.Owner, len(others), strings.Join(shown, ", "))))
	}
	return out, err
}

func (c *Permissions) othersOf(site discovery.Site) []string {
	var out []string
	for _, n := range c.owners[site.Owner] {
		if n != site.Name {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func groupName(gid uint32) string {
	if g, err := lookupGroup(gid); err == nil {
		return g
	}
	return fmt.Sprint(gid)
}

// listFinding names up to five paths, then sums up the rest.
func listFinding(add func(sev findings.Severity, k kind, path, msg string) findings.Finding, sev findings.Severity, paths []string, k kind, command, msg string) []findings.Finding {
	sort.Strings(paths)
	var out []findings.Finding
	for i, p := range paths {
		if i == 5 {
			out = append(out, add(sev, moreKind("permissions", "more "+k.key, fmt.Sprintf("%d more files or directories open to every user", len(paths)-5), 0), filepath.Dir(p), fmt.Sprintf("%d more: %s", len(paths)-5, msg)))
			break
		}
		out = append(out, add(sev, k.named(p).run(command, p), p, msg))
	}
	return out
}

type writable struct{ dirs, php, other []string }

// worldWritable walks the site (the project for Composer layouts, uploads
// even when linked to a shared directory) for entries writable by others.
func worldWritable(ctx context.Context, site discovery.Site) (writable, error) {
	var w writable
	root := site.WebRoot
	if site.ProjectRoot != "" && strings.HasPrefix(site.WebRoot, site.ProjectRoot) {
		root = site.ProjectRoot
	}
	unreadable := 0
	var walk func(dir string) error
	walk = func(dir string) error {
		return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				unreadable++
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.Type()&fs.ModeSymlink != 0 {
				// uploads of deployments: a link to a shared directory.
				if site.ContentDir != "" && path == filepath.Join(site.ContentDir, "uploads") {
					return walk(resolveDir(path))
				}
				return nil
			}
			if d.IsDir() && path != dir {
				if skipIntegrityDirs[d.Name()] {
					return fs.SkipDir
				}
				// Another WordPress in a subdirectory is a site of its own.
				if path != site.CoreDir {
					if _, err := os.Stat(filepath.Join(path, "wp-settings.php")); err == nil {
						return fs.SkipDir
					}
				}
			}
			info, err := d.Info()
			if err != nil {
				unreadable++
				return nil
			}
			if info.Mode().Perm()&0o002 == 0 {
				return nil
			}
			switch {
			case d.IsDir():
				w.dirs = append(w.dirs, path)
			case isPHP(strings.ToLower(d.Name())):
				w.php = append(w.php, path)
			default:
				w.other = append(w.other, path)
			}
			return nil
		})
	}
	if err := walk(root); err != nil {
		return w, err
	}
	if unreadable > 0 {
		return w, fmt.Errorf("%d files or directories could not be read", unreadable)
	}
	return w, nil
}

var errNoGroup = errors.New("group not found")

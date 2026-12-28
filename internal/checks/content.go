package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// ContentMalware looks for known malware in themes, plugins, mu-plugins and
// the other files of the content directory (uploads has its own check).
//
// Plugins can hold thousands of files, so results are cached per file: a
// later scan only reads files that are new or changed. Each site has its
// own cache file, loaded and released around its scan, so that memory
// depends on the largest site and not on the whole server (a million
// cached files take about 300 MB).
type ContentMalware struct {
	// dir holds the cache files ("" = no cache).
	dir string
}

// NewContentMalware returns the check. With a state directory in env the
// per-file results are cached there.
func NewContentMalware(env *Env) *ContentMalware {
	c := &ContentMalware{}
	if env != nil && env.StateDir != "" {
		c.dir = filepath.Join(env.StateDir, "content-cache")
	}
	return c
}

func (c *ContentMalware) ID() string { return "content-malware" }

// cachePath returns the cache file of a site.
func (c *ContentMalware) cachePath(site discovery.Site) string {
	return siteCachePath(c.dir, site.WebRoot)
}

// Close removes the caches of sites not scanned for a month and the single
// cache file of earlier versions. Failures only cost a re-read.
func (c *ContentMalware) Close() error {
	if c.dir == "" {
		return nil
	}
	os.Remove(filepath.Join(filepath.Dir(c.dir), "content-cache.gob"))
	pruneCaches(c.dir)
	return nil
}

// skipContentDirs are not scanned: caches, logs, backups (archives, not
// executed) and dependencies of build tools.
var skipContentDirs = map[string]bool{
	"cache": true, "wflogs": true, "upgrade": true, "upgrade-temp-backup": true,
	"node_modules": true, ".git": true, "updraft": true, "ai1wm-backups": true,
}

// securityPlugins contain malware signatures themselves, which would match.
var securityPlugins = map[string]bool{
	"wordfence": true, "sucuri-scanner": true, "gotmls": true, "ninjafirewall": true,
	"malcare-security": true, "all-in-one-wp-security-and-firewall": true, "wp-cerber": true,
	"security-malware-firewall": true, "anti-malware": true, "wpscan": true, "defender-security": true,
}

const (
	// Files up to maxWholeFile are read entirely; larger ones only at the
	// beginning and at the end, where injected code usually sits.
	maxWholeFile = 2 << 20
	edgeBytes    = 256 << 10
)

// readForScan is replaced in tests to count file reads.
var readForScan = readHeadTail

func (c *ContentMalware) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if site.ContentDir == "" {
		return nil, errors.New("content directory unknown: themes and plugins not checked")
	}
	cache := loadFileCache(c.cachePath(site), cacheVersion)
	// A failure to save only means the next scan reads every file again.
	defer cache.save()
	uploads := filepath.Join(site.ContentDir, "uploads")
	plugins := filepath.Join(site.ContentDir, "plugins")

	var (
		hits       []findings.Finding
		unreadable int
	)
	visit := func(path string, d fs.DirEntry, err error) error {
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
		if d.IsDir() {
			if path == uploads || skipContentDirs[d.Name()] ||
				(filepath.Dir(path) == plugins && securityPlugins[d.Name()]) {
				return fs.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		isJS := strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".mjs")
		if !d.Type().IsRegular() || !(isPHP(name) || isJS || name == ".htaccess") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			unreadable++
			return nil
		}
		key := fileKeyOf(info)
		result, cached := cache.get(path, key)
		if !cached {
			data, err := readForScan(path, info.Size())
			if err != nil {
				unreadable++
				return nil
			}
			if name == ".htaccess" {
				if malwareAllowList(data) != nil {
					result = "an .htaccess that allows only a list of PHP files (known malware)"
				}
			} else if isJS {
				result = matchJSFile(data)
			} else {
				result = matchPHPFile(data)
			}
			cache.put(path, key, result)
		}
		if result != "" {
			hits = append(hits, findings.Finding{
				Severity: signatureSeverity(result), Check: c.ID(), Site: site.WebRoot, Path: path,
				Message: "malware signature: " + result,
			})
		}
		return nil
	}

	var err error
	for _, root := range scanRoots(site) {
		if werr := filepath.WalkDir(root, visit); werr != nil {
			err = werr
			break
		}
	}

	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })
	out := groupHtaccess(hits)
	out = capFindings(out, findings.Finding{Severity: findings.Critical, Check: c.ID(), Site: site.WebRoot, Path: site.ContentDir}, "more files with malware signatures")
	if err != nil {
		return out, err
	}
	if unreadable > 0 {
		return out, fmt.Errorf("%d files or directories could not be read", unreadable)
	}
	return out, nil
}

// groupHtaccess merges the allow-list .htaccess files, which that malware
// writes in every directory, into one finding.
func groupHtaccess(hits []findings.Finding) []findings.Finding {
	var out, ht []findings.Finding
	for _, h := range hits {
		if filepath.Base(h.Path) == ".htaccess" {
			ht = append(ht, h)
		} else {
			out = append(out, h)
		}
	}
	switch len(ht) {
	case 0:
	case 1:
		out = append(out, ht[0])
	default:
		g := ht[0]
		g.Message = fmt.Sprintf("%d .htaccess files allow only a list of PHP files (known malware)", len(ht))
		out = append(out, g)
	}
	return out
}

// readHeadTail reads a whole file, or its first and last edgeBytes when it
// is larger than maxWholeFile.
func readHeadTail(path string, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size <= maxWholeFile {
		return io.ReadAll(io.LimitReader(f, maxWholeFile))
	}
	buf := make([]byte, 2*edgeBytes+1)
	if _, err := io.ReadFull(f, buf[:edgeBytes]); err != nil {
		return nil, err
	}
	buf[edgeBytes] = '\n'
	if _, err := f.ReadAt(buf[edgeBytes+1:], size-edgeBytes); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf, nil
}

// projectDirs hold the PHP code of Composer-based projects outside the web
// root: Radicle keeps the theme's code in app/ and resources/ (its theme
// directory only has index.php and style.css), Bedrock its configuration in
// config/, both their dependencies in vendor/. storage/ (caches, compiled
// views) is left out.
var projectDirs = []string{"app", "config", "resources", "routes", "bootstrap", "vendor"}

// scanRoots lists the directories content-malware walks for a site.
func scanRoots(site discovery.Site) []string {
	roots := []string{site.ContentDir}
	if site.ProjectRoot == "" || site.ProjectRoot == site.WebRoot {
		return roots
	}
	for _, d := range projectDirs {
		dir := filepath.Join(site.ProjectRoot, d)
		// The content directory may itself be called app (Bedrock: web/app),
		// but under the web root, never directly under the project root.
		if dir == site.ContentDir {
			continue
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			roots = append(roots, dir)
		}
	}
	return roots
}

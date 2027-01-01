package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/integrity"
	"github.com/encodia/wpatrol/internal/vulns"
)

// PluginIntegrity checks the files of plugins and themes. Those published
// on wordpress.org are compared with the official release of the installed
// version; the others (premium, custom, mu-plugins) with a reference
// recorded at the first scan, renewed by updates and deploys. Malware is
// often added to legitimate files, where signatures may not find it.
type PluginIntegrity struct {
	official *integrity.Official
	stateDir string
	// core provides the hashes of the plugins and themes shipped with
	// WordPress, whose copies can differ from their wordpress.org releases
	// (Hello Dolly does). Shared with core-integrity by Default.
	core *CoreIntegrity
}

// NewPluginIntegrity returns the check; with a state directory the official
// hashes, the file hashes and the references are kept there.
func NewPluginIntegrity(env *Env) *PluginIntegrity {
	c := &PluginIntegrity{official: &integrity.Official{UserAgent: "wpatrol", HTTP: &http.Client{Timeout: 2 * time.Minute}}, core: NewCoreIntegrity(env)}
	if env != nil {
		c.official.UserAgent = env.userAgent()
		c.official.BaseURL = env.WordPressDownloads
		c.stateDir = env.StateDir
		if env.StateDir != "" {
			c.official.CacheDir = filepath.Join(env.StateDir, "official-sums")
		}
	}
	return c
}

func (c *PluginIntegrity) ID() string { return "plugin-integrity" }

// Close removes the hash caches of sites not scanned for a month.
func (c *PluginIntegrity) Close() error {
	if c.stateDir == "" {
		return nil
	}
	for _, d := range []string{"integrity-cache", "official-sums"} {
		entries, _ := os.ReadDir(filepath.Join(c.stateDir, d))
		for _, e := range entries {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > cacheMaxAge {
				os.Remove(filepath.Join(c.stateDir, d, e.Name()))
			}
		}
	}
	return nil
}

// component is a plugin, a theme or the mu-plugins of a site.
type component struct {
	key, kind, slug, name, version string
	path                           string // directory, or the file of a single-file plugin
}

func (cp component) label() string {
	if cp.kind == "mu-plugins" {
		return "mu-plugins"
	}
	v := cp.version
	if v == "" {
		v = "(no version)"
	}
	return fmt.Sprintf("%s %q %s", cp.kind, cp.name, v)
}

func components(site discovery.Site) ([]component, error) {
	inv, err := vulns.Inventory(site)
	var out []component
	for _, sw := range inv {
		if sw.Kind == "core" {
			continue
		}
		out = append(out, component{key: sw.Kind + "/" + sw.Slug, kind: sw.Kind, slug: sw.Slug, name: sw.Name, version: sw.Version, path: sw.Path})
	}
	if site.ContentDir != "" {
		mu := filepath.Join(site.ContentDir, "mu-plugins")
		if info, err := os.Stat(mu); err == nil && info.IsDir() {
			out = append(out, component{key: "mu-plugins", kind: "mu-plugins", name: "mu-plugins", path: mu})
		}
	}
	return out, err
}

var reReleasePart = regexp.MustCompile(`/releases/[^/]+`)

func releaseOf(site discovery.Site) string {
	return reReleasePart.FindString(filepath.ToSlash(site.WebRoot))
}

// skipIntegrityDirs are not part of the code of a plugin or theme.
var skipIntegrityDirs = map[string]bool{".git": true, "node_modules": true, ".svn": true}

// hasher computes file hashes, reusing the cached ones of unchanged files.
type hasher struct {
	cache      *fileCache
	unreadable int
}

func (h *hasher) hash(path string, info fs.FileInfo) (string, bool) {
	key := fileKeyOf(info)
	if v, ok := h.cache.get(path, key); ok {
		return v, true
	}
	f, err := os.Open(path)
	if err != nil {
		h.unreadable++
		return "", false
	}
	defer f.Close()
	s := sha256.New()
	if _, err := io.Copy(s, f); err != nil {
		h.unreadable++
		return "", false
	}
	v := hex.EncodeToString(s.Sum(nil))
	h.cache.put(path, key, v)
	return v, true
}

// files hashes the files of a component selected by want (relative path,
// with forward slashes), returning relative path -> SHA-256.
func (h *hasher) files(cp component, want func(rel string) bool) map[string]string {
	out := map[string]string{}
	info, err := os.Stat(cp.path)
	if err != nil {
		h.unreadable++
		return out
	}
	if !info.IsDir() { // single-file plugin
		if rel := filepath.Base(cp.path); want(rel) {
			if v, ok := h.hash(cp.path, info); ok {
				out[rel] = v
			}
		}
		return out
	}
	filepath.WalkDir(cp.path, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			h.unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != cp.path && skipIntegrityDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(cp.path, path)
		rel = filepath.ToSlash(rel)
		if !want(rel) {
			return nil
		}
		if info, err := d.Info(); err == nil {
			if v, ok := h.hash(path, info); ok {
				out[rel] = v
			}
		}
		return nil
	})
	return out
}

func isScript(rel string) bool {
	n := strings.ToLower(filepath.Base(rel))
	return isPHP(n) || n == ".htaccess" || n == ".user.ini" || n == "php.ini"
}

func isJS(rel string) bool {
	return strings.HasSuffix(strings.ToLower(rel), ".js")
}

// perComponent bounds the files named per plugin or theme.
const perComponent = 5

func (c *PluginIntegrity) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	comps, invErr := components(site)
	key := admins.Key(site)
	h := &hasher{cache: loadFileCache(c.cachePath(key), cacheVersion)}
	defer h.cache.save()
	base, err := integrity.OpenBaseline(c.baseDir(), key)
	if err != nil {
		return nil, err
	}
	release := releaseOf(site)
	kept := map[string]bool{}
	var out []findings.Finding
	var fetchErr error
	for _, cp := range comps {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		var sums integrity.Sums
		found := false
		if cp.kind != "mu-plugins" && cp.version != "" {
			sums, found, err = c.official.Get(ctx, cp.kind, cp.slug, cp.version)
			if err != nil {
				fetchErr = err
				continue
			}
		}
		if found && c.sameRelease(cp, sums) {
			out = append(out, c.compareOfficial(ctx, site, cp, sums, h)...)
			continue
		}
		kept[cp.key] = true
		out = append(out, c.compareBaseline(site, cp, base, release, h)...)
	}
	base.Keep(kept)
	if err := base.Save(); err != nil {
		return out, fmt.Errorf("cannot save the plugin and theme references: %w", err)
	}
	switch {
	case invErr != nil:
		return out, fmt.Errorf("installed plugins and themes: %w", invErr)
	case fetchErr != nil:
		return out, fmt.Errorf("some plugins and themes could not be verified: %w", fetchErr)
	case h.unreadable > 0:
		return out, fmt.Errorf("%d plugin or theme files could not be read", h.unreadable)
	}
	return out, nil
}

// sameRelease tells whether the directory holds the wordpress.org release:
// a custom or premium plugin can use the slug of an unrelated one. Most of
// the official files must be there.
func (c *PluginIntegrity) sameRelease(cp component, sums integrity.Sums) bool {
	info, err := os.Stat(cp.path)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		_, ok := sums[filepath.Base(cp.path)]
		return ok
	}
	present := 0
	for rel := range sums {
		if _, err := os.Stat(filepath.Join(cp.path, filepath.FromSlash(rel))); err == nil {
			present++
		}
	}
	return present*2 >= len(sums)
}

func (c *PluginIntegrity) compareOfficial(ctx context.Context, site discovery.Site, cp component, sums integrity.Sums, h *hasher) []findings.Finding {
	want := func(rel string) bool {
		if _, ok := sums[rel]; ok {
			return isScript(rel) || isJS(rel)
		}
		return isScript(rel)
	}
	got := h.files(cp, want)
	var modified, modifiedJS, added []string
	var bundled map[string]string
	shipped := func(rel string) bool {
		// The copy shipped with WordPress (wp-content/plugins/hello.php…).
		if bundled == nil {
			bundled = c.core.bundledSums(ctx, site)
			if bundled == nil {
				bundled = map[string]string{}
			}
		}
		full := cp.path
		if info, err := os.Stat(cp.path); err == nil && info.IsDir() {
			full = filepath.Join(cp.path, filepath.FromSlash(rel))
		}
		// The core package lists them under wp-content/, whatever the
		// content directory is called (app/ in Bedrock, content/ in Radicle).
		relContent, err := filepath.Rel(site.ContentDir, full)
		if err != nil || site.ContentDir == "" || strings.HasPrefix(relContent, "..") {
			return false
		}
		want, ok := bundled["wp-content/"+filepath.ToSlash(relContent)]
		if !ok {
			return false
		}
		got, err := md5File(full)
		return err == nil && strings.EqualFold(got, want)
	}
	for rel, sum := range got {
		official, ok := sums[rel]
		if ok && !hashIn(official, sum) && shipped(rel) {
			continue
		}
		switch {
		case !ok:
			added = append(added, rel)
		case !hashIn(official, sum) && isJS(rel):
			modifiedJS = append(modifiedJS, rel)
		case !hashIn(official, sum):
			modified = append(modified, rel)
		}
	}
	add := func(sev findings.Severity, k kind, list []string, msg string) []findings.Finding {
		return c.report(site, cp, sev, k, list, msg)
	}
	var out []findings.Finding
	out = append(out, add(findings.Critical, fileModified, modified, "file differs from the official release on wordpress.org")...)
	out = append(out, add(findings.High, fileAdded, added, "PHP file not in the official release on wordpress.org")...)
	out = append(out, add(findings.High, fileModified, modifiedJS, "JavaScript file differs from the official release on wordpress.org")...)
	return out
}

func (c *PluginIntegrity) compareBaseline(site discovery.Site, cp component, base *integrity.Baseline, release string, h *hasher) []findings.Finding {
	got := h.files(cp, func(rel string) bool { return isScript(rel) || isJS(rel) })
	ref, ok := base.Get(cp.key)
	if !ok || ref.Version != cp.version || ref.Release != release {
		// First scan, an update or a deploy: the new files are the reference.
		base.Set(cp.key, integrity.Component{Version: cp.version, Release: release, Recorded: time.Now(), Files: got})
		return nil
	}
	var changed, changedJS, added []string
	for rel, sum := range got {
		old, ok := ref.Files[rel]
		switch {
		case !ok && isScript(rel):
			added = append(added, rel)
		case !ok:
			changedJS = append(changedJS, rel) // a new JavaScript file
		case old != sum && isJS(rel):
			changedJS = append(changedJS, rel)
		case old != sum:
			changed = append(changed, rel)
		}
	}
	since := ref.Recorded.Local().Format("2006-01-02")
	hint := " (approve with: wpatrol approve " + site.Name + ")"
	known := approveFix(site.Name, treatAsAttack)
	changedKind, newKind := fileChanged.plus(since).fixedBy(known), fileNew.plus(since).fixedBy(known)
	// The date of the reference is part of the keys: after an approval, a
	// new change is a new problem.
	var out []findings.Finding
	out = append(out, c.report(site, cp, findings.High, changedKind, changed, "file changed since "+since+" without a new version or deploy"+hint)...)
	out = append(out, c.report(site, cp, findings.High, newKind, added, "PHP file added since "+since+" without a new version or deploy"+hint)...)
	out = append(out, c.report(site, cp, findings.Medium, changedKind, changedJS, "JavaScript file changed or added since "+since+" without a new version or deploy"+hint)...)
	return out
}

// report makes one finding per file, up to perComponent, then one for the
// rest.
func (c *PluginIntegrity) report(site discovery.Site, cp component, sev findings.Severity, k kind, rels []string, msg string) []findings.Finding {
	sort.Strings(rels)
	dir := cp.path
	if info, err := os.Stat(cp.path); err == nil && !info.IsDir() {
		dir = filepath.Dir(cp.path)
	}
	name, details := "mu-plugins", findings.Details{}
	if cp.kind != "mu-plugins" {
		name = cp.name
		details.Component, details.Installed = cp.kind+"/"+cp.slug, cp.version
	}
	var out []findings.Finding
	for i, rel := range rels {
		if i == perComponent {
			n := len(rels) - perComponent
			more := moreKind(c.ID(), k.key+" "+sev.String(), fmt.Sprintf("%d more files of %s to check", n, inTitle(name)), n)
			out = append(out, more.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Path: cp.path,
				Message: fmt.Sprintf("%s: %d more files: %s", cp.label(), n, msg), Details: details}))
			break
		}
		out = append(out, k.about(name).of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot,
			Path: filepath.Join(dir, filepath.FromSlash(rel)), Message: cp.label() + ": " + msg, Details: details}))
	}
	return out
}

func hashIn(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func (c *PluginIntegrity) cachePath(key string) string {
	if c.stateDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.stateDir, "integrity-cache", hex.EncodeToString(sum[:8])+".gob")
}

func (c *PluginIntegrity) baseDir() string {
	if c.stateDir == "" {
		return ""
	}
	return filepath.Join(c.stateDir, "integrity")
}

// Approve records the current files of the plugins and themes of a site
// that wordpress.org cannot verify as their new reference. It returns how
// many components were recorded.
func (c *PluginIntegrity) Approve(ctx context.Context, site discovery.Site) (int, error) {
	comps, err := components(site)
	if err != nil {
		return 0, err
	}
	key := admins.Key(site)
	h := &hasher{cache: loadFileCache(c.cachePath(key), cacheVersion)}
	defer h.cache.save()
	base, err := integrity.OpenBaseline(c.baseDir(), key)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, cp := range comps {
		if cp.kind != "mu-plugins" && cp.version != "" {
			sums, found, err := c.official.Get(ctx, cp.kind, cp.slug, cp.version)
			if err != nil {
				return n, err
			}
			if found && c.sameRelease(cp, sums) {
				continue // verified against wordpress.org: nothing to approve
			}
		}
		got := h.files(cp, func(rel string) bool { return isScript(rel) || isJS(rel) })
		base.Set(cp.key, integrity.Component{Version: cp.version, Release: releaseOf(site), Recorded: time.Now(), Files: got})
		n++
	}
	return n, base.Save()
}

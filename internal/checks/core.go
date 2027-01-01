package checks

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// maxDetailed caps how many files of one kind are listed individually for a
// site; the rest are summarised in a single finding so a broken update does
// not flood the report.
const maxDetailed = 25

// ignoredExtras are files commonly created in core directories by PHP or the
// operating system; they are not part of WordPress but are not suspicious.
var ignoredExtras = map[string]bool{
	"error_log":    true,
	"php_errorlog": true,
	".DS_Store":    true,
}

// CoreIntegrity compares the core files with the official checksums
// published by wordpress.org for the installed version and locale.
type CoreIntegrity struct {
	env   *Env
	mu    sync.Mutex
	cache map[string]map[string]string // "version|locale" -> path -> md5
	// dir keeps, per site, the MD5 of each core file with its size, times
	// and inode, so that unchanged files are not read again ("" = none).
	dir string
}

// NewCoreIntegrity returns the core integrity check.
func NewCoreIntegrity(env *Env) *CoreIntegrity {
	c := &CoreIntegrity{env: env, cache: map[string]map[string]string{}}
	if env != nil && env.StateDir != "" {
		c.dir = filepath.Join(env.StateDir, "core-cache")
	}
	return c
}

// Close removes the hash caches of sites not scanned for a month.
func (c *CoreIntegrity) Close() error {
	pruneCaches(c.dir)
	return nil
}

func (c *CoreIntegrity) ID() string { return "core-integrity" }

// bundledSums returns the MD5 hashes of the core package of a site, which
// also lists the plugins and themes WordPress ships (Hello Dolly, Akismet,
// default themes); nil when they cannot be had.
func (c *CoreIntegrity) bundledSums(ctx context.Context, site discovery.Site) map[string]string {
	if site.Version == "" || c.env == nil || c.env.HTTP == nil || c.env.WordPressAPI == "" {
		return nil
	}
	for _, locale := range []string{site.Locale, "en_US"} {
		if locale == "" {
			continue
		}
		if sums, err := c.checksums(ctx, site.Version, locale); err == nil && sums != nil {
			return sums
		}
	}
	return nil
}

func (c *CoreIntegrity) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if site.Version == "" {
		return nil, errors.New("WordPress version unknown: core files not verified")
	}
	locale := site.Locale
	if locale == "" {
		locale = "en_US"
	}
	sums, err := c.checksums(ctx, site.Version, locale)
	if err != nil {
		return nil, err
	}
	fallback := false
	if sums == nil && locale != "en_US" {
		// No localized checksums: fall back to the English package. Localized
		// packages change version.php, so that file is skipped below.
		fallback = true
		if sums, err = c.checksums(ctx, site.Version, "en_US"); err != nil {
			return nil, err
		}
	}
	if sums == nil {
		return nil, fmt.Errorf("wordpress.org has no checksums for version %s: core files not verified", site.Version)
	}

	var (
		out        []findings.Finding
		modified   []findings.Finding
		missing    []string
		unreadable int
	)
	add := func(sev findings.Severity, key, path, msg string) findings.Finding {
		return findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Key: key, Path: path, Message: msg}
	}

	hashes := loadFileCache(siteCachePath(c.dir, site.WebRoot), coreCacheVersion)
	defer hashes.save()
	for rel, want := range sums {
		if strings.HasPrefix(rel, "wp-content/") {
			continue // bundled themes and plugins are updated or removed independently
		}
		if fallback && rel == "wp-includes/version.php" {
			continue
		}
		full := filepath.Join(site.CoreDir, filepath.FromSlash(rel))
		got, err := md5Cached(hashes, full)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Files in the core root (readme.html, license.txt, wp-config-sample.php)
			// are often deleted on purpose; missing files in wp-admin or wp-includes are not.
			// Text files (license.txt, readme.txt) are removed by some deploy
			// scripts and cannot affect security.
			if inCoreSubdir(rel) && !strings.HasSuffix(strings.ToLower(rel), ".txt") {
				missing = append(missing, full)
			}
		case err != nil:
			unreadable++
		case got != want && rel == "wp-config-sample.php":
			// Often edited by hand and never loaded by WordPress.
			if dangerous, err := fileContainsDangerous(full); err != nil {
				unreadable++
			} else if dangerous {
				modified = append(modified, add(findings.Critical, "modified", full, "wp-config-sample.php was modified and contains suspicious code (eval, system, base64_decode...)"))
			} else {
				modified = append(modified, add(findings.Low, "modified", full, "wp-config-sample.php was edited (WordPress never loads it)"))
			}
		case got != want:
			modified = append(modified, add(modifiedSeverity(rel), "modified", full, "core file differs from the official WordPress "+site.Version+" release"))
		}
	}

	sort.Slice(modified, func(i, j int) bool { return modified[i].Path < modified[j].Path })
	out = append(out, capFindings(modified, add(findings.Critical, "", "", ""), "more core files differ from the official release")...)

	extras, truncated, err := c.extraFiles(site, sums)
	if err != nil {
		unreadable++
	}

	// Files missing because an extraction cut their names at 100 characters
	// are one problem with one fix: reported together.
	sort.Strings(missing)
	hasTruncation := len(truncated) > 0
	var plain, cut []string
	for _, p := range missing {
		rel, _ := filepath.Rel(site.CoreDir, p)
		_, hasCopy := truncated[p]
		if hasCopy || (hasTruncation && len("wordpress/"+filepath.ToSlash(rel)) > 100) {
			cut = append(cut, p)
			delete(truncated, p)
			continue
		}
		plain = append(plain, p)
	}
	hint := fmt.Sprintf(truncationHint, site.Version)
	switch len(cut) {
	case 0:
	case 1:
		out = append(out, add(findings.Medium, "cut names", cut[0], "core file is missing: its name was cut at 100 characters when the WordPress archive was extracted. "+hint))
	default:
		out = append(out, add(findings.Medium, "cut names", commonDir(cut),
			fmt.Sprintf("%d core files are missing: their names were cut at 100 characters when the WordPress archive was extracted. %s", len(cut), hint)))
	}
	for i, p := range plain {
		if i == maxDetailed {
			out = append(out, add(findings.Medium, "more missing", "", fmt.Sprintf("%d more core files are missing", len(plain)-maxDetailed)))
			break
		}
		out = append(out, add(findings.Medium, "missing", p, "core file is missing"))
	}

	// Truncated copies of files that also exist with their full name: leftovers.
	var copies []string
	for _, cp := range truncated {
		copies = append(copies, cp)
	}
	sort.Strings(copies)
	switch len(copies) {
	case 0:
	case 1:
		out = append(out, add(findings.Low, "truncated copies", copies[0], "truncated copy of a core file, left by an incomplete extraction of the WordPress archive: safe to delete"))
	default:
		out = append(out, add(findings.Low, "truncated copies", commonDir(copies),
			fmt.Sprintf("%d truncated copies of core files, left by an incomplete extraction of the WordPress archive: safe to delete", len(copies))))
	}
	out = append(out, extras...)

	if unreadable > 0 {
		return out, fmt.Errorf("%d core files could not be read", unreadable)
	}
	return out, nil
}

// extraFiles reports files that are not part of the official release: in
// wp-admin and wp-includes any extra file is suspicious; in the core root
// only unexpected PHP files are.
//
// It also returns the files that are truncated copies of core files, keyed
// by the full path of the file they are a copy of.
func (c *CoreIntegrity) extraFiles(site discovery.Site, sums map[string]string) ([]findings.Finding, map[string]string, error) {
	var extraPHP, extraOther []findings.Finding
	truncated := map[string]string{}
	var htaccess []string
	listings := 0
	add := func(sev findings.Severity, key, path, msg string) findings.Finding {
		return findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Key: key, Path: path, Message: msg}
	}

	var walkErr error
	for _, sub := range []string{"wp-admin", "wp-includes"} {
		err := filepath.WalkDir(filepath.Join(site.CoreDir, sub), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					walkErr = err
				}
				return nil
			}
			if d.IsDir() || ignoredExtras[d.Name()] {
				return nil
			}
			rel, _ := filepath.Rel(site.CoreDir, path)
			if _, ok := sums[filepath.ToSlash(rel)]; ok {
				return nil
			}
			switch name := strings.ToLower(d.Name()); {
			case knownMalwareNames[name] != "":
				extraPHP = append(extraPHP, add(findings.Critical, "malware name", path, "file name used by known malware ("+knownMalwareNames[name]+")"))
			case isPHP(name):
				extraPHP = append(extraPHP, add(findings.High, "extra php", path, "PHP file not part of WordPress found in a core directory"))
			case name == ".user.ini" || name == "php.ini":
				extraPHP = append(extraPHP, add(findings.High, "php settings", path, "PHP configuration file in a core directory: it can load code on every request (auto_prepend_file)"))
			case name == ".htaccess":
				htaccess = append(htaccess, path)
			case name == ".listing":
				listings++
			case truncatedOf(filepath.ToSlash(rel), sums) != "":
				truncated[filepath.Join(site.CoreDir, filepath.FromSlash(truncatedOf(filepath.ToSlash(rel), sums)))] = path
			case isBackupOfCore(filepath.ToSlash(rel), sums):
				extraOther = append(extraOther, add(findings.Low, "backup copy", path, "backup copy of a core file (left by a manual edit or patch): delete it if it is not needed"))
			default:
				extraOther = append(extraOther, add(findings.Low, "extra file", path, "file not part of WordPress found in a core directory"))
			}
			return nil
		})
		if err != nil {
			walkErr = err
		}
	}

	// Core root. In a classic layout it is also the web root, where other PHP
	// files can legitimately live, hence a lower severity than in a dedicated
	// core directory (Bedrock, Radicle).
	rootSeverity := findings.High
	if site.CoreDir == site.WebRoot {
		rootSeverity = findings.Medium
	}
	entries, err := os.ReadDir(site.CoreDir)
	if err != nil {
		walkErr = err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isPHP(name) || name == "wp-config.php" {
			continue
		}
		if _, ok := sums[name]; ok {
			continue
		}
		full := filepath.Join(site.CoreDir, name)
		if known, err := knownRootFile(full); err != nil {
			walkErr = err
		} else if known {
			continue
		}
		if tool, err := deploymentTool(full); err != nil {
			walkErr = err
		} else if tool != "" {
			extraOther = append(extraOther, add(findings.Low, "deployment tool", full, tool+" in the web root: harmless, but deployment files are better kept out of it"))
			continue
		}
		extraPHP = append(extraPHP, add(rootSeverity, "extra php", filepath.Join(site.CoreDir, name), "PHP file not part of WordPress found in the core root"))
	}

	// Web root of layouts with WordPress in a subdirectory (Bedrock,
	// Radicle): it should only hold the front controller and the loader of
	// the configuration, and everything in it can be requested from the web.
	if site.WebRoot != site.CoreDir {
		entries, err := os.ReadDir(site.WebRoot)
		if err != nil {
			walkErr = err
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !isPHP(name) || expectedWebRootFiles[name] {
				continue
			}
			extraPHP = append(extraPHP, add(findings.High, "extra php", filepath.Join(site.WebRoot, name),
				"PHP file in the web root of a "+string(site.Layout)+" site, where only index.php and wp-config.php belong"))
		}
	}

	// .htaccess files. One in wp-admin or wp-includes is often hardening; one
	// in many subdirectories is what some malware does to block access to
	// everything but its own files.
	nested := 0
	for _, h := range htaccess {
		if d := filepath.Dir(h); d != filepath.Join(site.CoreDir, "wp-admin") && d != filepath.Join(site.CoreDir, "wp-includes") {
			nested++
		}
	}
	if sample, names := malwareHtaccess(htaccess, sums); sample != "" {
		msg := fmt.Sprintf("%d .htaccess files in core directories allow only a list of PHP files: the signature of known malware", len(htaccess))
		if len(names) > 0 {
			msg += ". Files it allows that are not part of WordPress, probably backdoors: " + strings.Join(names, ", ")
		}
		extraPHP = append(extraPHP, add(findings.Critical, "htaccess allow-list", sample, msg))
	} else if nested >= 3 {
		extraOther = append(extraOther, add(findings.High, "htaccess pattern", filepath.Join(site.CoreDir, "wp-admin"),
			fmt.Sprintf(".htaccess files in %d core directories: a pattern typical of malware that blocks every file except its own", len(htaccess))))
	} else {
		for _, h := range htaccess {
			extraOther = append(extraOther, add(findings.Info, "htaccess", h, "Apache configuration file in a core directory (often added as hardening: check its content)"))
		}
	}
	if listings > 0 {
		extraOther = append(extraOther, add(findings.Low, "listing files", site.CoreDir,
			fmt.Sprintf("%d .listing files in core directories: left by wget when the site was copied over FTP, safe to delete", listings)))
	}

	var out []findings.Finding
	out = append(out, capFindings(extraPHP, add(findings.High, "", "", ""), "more unexpected PHP files in core directories")...)
	out = append(out, capFindings(extraOther, add(findings.Low, "", "", ""), "more unexpected files in core directories")...)
	return out, truncated, walkErr
}

// truncationHint explains the usual cause: "wp core download" extracts the
// .tar.gz with PHP's PharData, which reads only the 100-byte tar name field
// (https://core.trac.wordpress.org/ticket/65320, fixed in WP-CLI).
const truncationHint = "Typical of \"wp core download\" (WP-CLI up to 2.12): reinstall the core with \"wp core update --force --version=%s\", which uses the .zip and works with any WP-CLI, then delete the truncated copies"

// commonDir returns the deepest directory containing all the paths.
func commonDir(paths []string) string {
	dir := filepath.Dir(paths[0])
	for _, p := range paths[1:] {
		for dir != "/" && dir != "." && !strings.HasPrefix(p, dir+string(filepath.Separator)) {
			dir = filepath.Dir(dir)
		}
	}
	return dir
}

// truncatedOf returns the core file whose path starts with rel, when rel
// looks like a cut-off copy of it (tar without long-name support truncates
// "wordpress/<path>" at 100 characters).
func truncatedOf(rel string, sums map[string]string) string {
	if len("wordpress/"+rel) < 95 {
		return ""
	}
	for expected := range sums {
		if len(expected) > len(rel) && strings.HasPrefix(expected, rel) {
			return expected
		}
	}
	return ""
}

var backupSuffixes = []string{".orig", ".bak", ".old", ".save", ".rej", ".backup", "~"}

// isBackupOfCore reports whether rel is a core file plus a backup suffix,
// e.g. wp-includes/load.php.orig left by patch(1).
func isBackupOfCore(rel string, sums map[string]string) bool {
	for _, suf := range backupSuffixes {
		if base, ok := strings.CutSuffix(rel, suf); ok {
			if _, core := sums[base]; core {
				return true
			}
		}
	}
	return false
}

// knownRootFile recognises PHP files that well-known plugins place next to
// WordPress, checking their content rather than trusting the name.
func knownRootFile(path string) (bool, error) {
	if filepath.Base(path) != "wordfence-waf.php" {
		return false, nil
	}
	data, err := readSmall(path, 4096)
	if err != nil || data == nil {
		return false, err
	}
	// Wordfence's WAF loader only includes the plugin's bootstrap file.
	return strings.Contains(string(data), "wordfence/waf/bootstrap.php") && !containsDangerous(data), nil
}

// readSmall reads a file up to limit bytes; it returns nil for larger files.
func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, err
	}
	return data, nil
}

// capFindings keeps the first maxDetailed findings and summarises the rest.
func capFindings(list []findings.Finding, summary findings.Finding, msg string) []findings.Finding {
	if len(list) <= maxDetailed {
		return list
	}
	summary.Message = fmt.Sprintf("%d %s", len(list)-maxDetailed, msg)
	summary.Key = moreKey(summary.Check, msg, len(list)-maxDetailed)
	return append(list[:maxDetailed:maxDetailed], summary)
}

// moreKey is the key of a finding that only counts what has no room. When
// these are signs of a compromise the count is part of it: one more infected
// file must not go unnoticed because there are many already.
func moreKey(check, what string, n int) string {
	if checkCategory[check] == findings.Compromise {
		return fmt.Sprintf("%d %s", n, what)
	}
	return what
}

func (c *CoreIntegrity) checksums(ctx context.Context, version, locale string) (map[string]string, error) {
	key := version + "|" + locale
	c.mu.Lock()
	sums, ok := c.cache[key]
	c.mu.Unlock()
	if ok {
		return sums, nil
	}

	q := url.Values{"version": {version}, "locale": {locale}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.env.WordPressAPI+"/core/checksums/1.0/?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.env.userAgent())
	resp, err := c.env.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not download core checksums: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not download core checksums: HTTP %d", resp.StatusCode)
	}

	var body struct {
		Checksums json.RawMessage `json:"checksums"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("invalid checksum response: %w", err)
	}
	// The API answers {"checksums": false} for an unknown version or locale.
	if len(body.Checksums) > 0 && body.Checksums[0] == '{' {
		if err := json.Unmarshal(body.Checksums, &sums); err != nil {
			return nil, fmt.Errorf("invalid checksum response: %w", err)
		}
	}

	c.mu.Lock()
	c.cache[key] = sums
	c.mu.Unlock()
	return sums, nil
}

func modifiedSeverity(rel string) findings.Severity {
	switch {
	case isPHP(rel):
		return findings.Critical
	case strings.HasSuffix(rel, ".js"):
		return findings.High // injected JavaScript is a common infection
	default:
		return findings.Medium
	}
}

func inCoreSubdir(rel string) bool {
	return strings.HasPrefix(rel, "wp-admin/") || strings.HasPrefix(rel, "wp-includes/")
}

// md5Cached returns the MD5 of a file, read again only when its size,
// modification time, change time or inode differ from those cached. The
// change time cannot be set back by the owner of a file (touch only sets the
// modification time), so a file modified after it was cached is read again.
// A file that changes while it is read is cached with its old key, and so is
// read again at the next scan.
func md5Cached(cache *fileCache, path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return md5File(path)
	}
	key := fileKeyOf(info)
	if v, ok := cache.get(path, key); ok {
		return v, nil
	}
	v, err := md5File(path)
	if err == nil {
		cache.put(path, key, v)
	}
	return v, err
}

func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// deployerRecipe matches the ways a Deployer recipe refers to Deployer:
// its namespace, imported functions or the bundled recipes.
var deployerRecipe = regexp.MustCompile(`(?i)namespace\s+Deployer\b|use\s+(function\s+)?Deployer\\|\bDeployer\\\w|require[^;\n]*['"]recipe/`)

// deploymentTool recognises deployment files that end up in the web root of
// sites deployed with Deployer: the recipe and CacheTool.
func deploymentTool(path string) (string, error) {
	switch filepath.Base(path) {
	case "cachetool.phar":
		return "CacheTool (opcache tool)", nil
	case "deploy.php":
		data, err := readSmall(path, 256<<10)
		if err != nil || data == nil {
			return "", err
		}
		if code, ok := stripComments(data); ok && deployerRecipe.Match(code) && !webInputOrObfuscation.Match(code) {
			return "Deployer recipe (deploy.php)", nil
		}
	}
	return "", nil
}

// malwareHtaccess looks for the allow-list .htaccess of known malware among
// the given files. It returns one matching file and the allowed names that
// are not WordPress core files (up to 15).
func malwareHtaccess(paths []string, sums map[string]string) (string, []string) {
	core := map[string]bool{}
	for rel := range sums {
		core[filepath.Base(rel)] = true
	}
	for _, p := range paths {
		data, err := readSmall(p, 256<<10)
		if err != nil || data == nil {
			continue
		}
		allowed := malwareAllowList(data)
		if allowed == nil {
			continue
		}
		seen := map[string]bool{}
		var foreign []string
		for _, n := range allowed {
			if !core[n] && !seen[n] {
				seen[n] = true
				foreign = append(foreign, n)
			}
		}
		sort.Strings(foreign)
		if len(foreign) > 15 {
			foreign = append(foreign[:15], "...")
		}
		return p, foreign
	}
	return "", nil
}

// knownMalwareNames are file names that infections drop into wp-admin and
// wp-includes. WP-VCD spreads through pirated ("nulled") themes and plugins:
// it adds these files to wp-includes and code to the themes' functions.php.
var knownMalwareNames = map[string]string{
	"wp-vcd.php":   "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
	"wp-tmp.php":   "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
	"wp-feed.php":  "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
	"class.wp.php": "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
}

// expectedWebRootFiles are the PHP files of the web root of Bedrock and
// Radicle (the front controller and the configuration loader).
var expectedWebRootFiles = map[string]bool{"index.php": true, "wp-config.php": true}

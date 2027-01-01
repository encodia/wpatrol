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
	"strconv"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/yara"
)

// ContentMalware looks for known malware in themes, plugins, mu-plugins and
// the other files of the content directory (uploads has its own check), and
// for dangerous directives in their .htaccess files and in the one of the
// web root.
//
// Plugins can hold thousands of files, so results are cached per file: a
// later scan only reads files that are new or changed. Each site has its
// own cache file, loaded and released around its scan, so that memory
// depends on the largest site and not on the whole server (a million
// cached files take about 300 MB).
//
// The YARA rules of the configuration, if any, are looked for after the
// built-in signatures, in the same .php and .js files.
type ContentMalware struct {
	// dir holds the cache files ("" = no cache).
	dir string
	env *Env
	// rules are the YARA rules (nil: none); rulesErr is why the configured
	// ones could not be loaded.
	rules    *yara.Rules
	rulesErr error
	// spent is the time the rules took in the whole scan.
	spent time.Duration
}

// The rules have a limited time, so that files or rules made to be slow do
// not keep the scan from ending: in a site, which must not take the time of
// the others, and in the whole scan. The files left out are reported and not
// cached: the next scan, which takes the results of the others from the
// cache, has time for them. They are replaced in tests.
var (
	maxSiteRules = 15 * time.Minute
	maxScanRules = time.Hour
)

// NewContentMalware returns the check. With a state directory in env the
// per-file results are cached there.
func NewContentMalware(env *Env) *ContentMalware {
	c := &ContentMalware{env: env}
	if env != nil && env.StateDir != "" {
		c.dir = filepath.Join(env.StateDir, "content-cache")
	}
	if env != nil {
		c.rules, c.rulesErr = env.MalwareRules, env.MalwareRulesErr
		if c.rules != nil && c.rules.Len() == 0 {
			c.rules = nil
		}
		if c.rules != nil {
			// The most severe rule that matches a file is the one reported.
			c.rules.Prioritise(func(r *yara.Rule) int { return int(ruleSeverity(r)) })
		}
	}
	return c
}

// rulePrefix marks, in the cache, a result that is a YARA rule: the index
// of the rule follows. The cache version includes the digest of the rules
// and the version of the engine, so an index always refers to the rules it
// was computed with.
const rulePrefix = "yara:"

// cacheVersion is the version of the cache files: results computed with
// other signatures or other rules are not reused.
func (c *ContentMalware) cacheVersion() string {
	if c.rules == nil {
		return cacheVersion
	}
	return cacheVersion + "+rules-" + yara.EngineVersion + "-" + c.rules.Digest()
}

// runRules is replaced in tests.
var runRules = (*yara.Rules).Match

// matchRules returns the cache result of the first rule matching data, as
// read by readHeadTail from a file of size bytes.
//
// spent is the time the rules took on the site.
func (c *ContentMalware) matchRules(ctx context.Context, spent *time.Duration, data []byte, size int64) (string, error) {
	if c.rules == nil {
		return "", nil
	}
	switch {
	case *spent >= maxSiteRules:
		return "", fmt.Errorf("the rules took more than %s on this site", maxSiteRules)
	case c.spent >= maxScanRules:
		return "", fmt.Errorf("the rules took more than %s in this scan", maxScanRules)
	}
	start := time.Now()
	i, err := runRules(c.rules, ctx, ruleFile(data, size))
	took := time.Since(start)
	*spent += took
	c.spent += took
	if err != nil || i < 0 {
		return "", err
	}
	return rulePrefix + strconv.Itoa(i), nil
}

// ruleFile describes to the rules what readHeadTail read.
func ruleFile(data []byte, size int64) yara.File {
	f := yara.File{Data: data, Size: size}
	if size > maxWholeFile {
		f.Head, f.Tail = edgeBytes, edgeBytes+1
	}
	return f
}

// describe returns the severity, kind and message of a cached result.
func (c *ContentMalware) describe(result string) (sev findings.Severity, k kind, msg string) {
	idx, isRule := strings.CutPrefix(result, rulePrefix)
	if !isRule {
		return signatureSeverity(result), malwareFile.plus(result).because("It matches the signature of known malware: " + result + "."), "malware signature: " + result
	}
	i, _ := strconv.Atoi(idx)
	var r *yara.Rule
	if c.rules != nil {
		r = c.rules.Rule(i)
	}
	if r == nil {
		return findings.High, malwareRule.because("It matches one of the external malware rules."), "malware rule (YARA)"
	}
	return ruleSeverity(r), malwareRule.plus(r.Name).because("It matches the external rule " + shownN(r.Name, 100) + "."), ruleMessage(r)
}

// ruleSeverity is the severity a rule declares in its meta section
// (severity = "critical"...), or the one its score stands for: 0-100, as in
// the rules of YARA Forge and signature-base. It is high for the others:
// external rules are less precise than the built-in signatures.
func ruleSeverity(r *yara.Rule) findings.Severity {
	if s, err := findings.ParseSeverity(r.Meta["severity"]); err == nil && s != findings.Info {
		return s
	}
	score, err := strconv.Atoi(r.Meta["score"])
	switch {
	case err != nil || score < 0 || score > 100:
		return findings.High
	case score >= 80:
		return findings.Critical
	case score >= 60:
		return findings.High
	}
	return findings.Medium
}

func ruleMessage(r *yara.Rule) string {
	msg := "malware rule (YARA): " + r.Name + " (" + filepath.Base(r.File) + ")"
	if d := strings.TrimSpace(r.Meta["description"]); d != "" {
		if r := []rune(d); len(r) > 200 {
			d = string(r[:200]) + "…"
		}
		msg += ": " + d
	}
	return msg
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

// skipContentDirs are not scanned, except for their .htaccess files: caches,
// logs, backups (archives, not executed) and dependencies of build tools.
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
	var (
		hits       []findings.Finding
		htaccess   []htaccessHit
		unreadable int
	)
	base := findings.Finding{Check: c.ID(), Site: site.WebRoot, Path: site.ContentDir}
	// What an .htaccess means depends on the address of the site: these
	// files are always read, not cached.
	reviewer := newHtaccessReviewer(ctx, c.env, site)
	visitHtaccess := func(path string) {
		if v := reviewer.review(path); v.allowList || v.threats != "" {
			htaccess = append(htaccess, htaccessHit{path: path, verdict: v, message: v.threats})
		}
	}
	report := func() []findings.Finding {
		return reportHtaccess(htaccess, base, "malware signature: an .htaccess that allows only a list of PHP files (known malware)",
			"%d .htaccess files allow only a list of PHP files (known malware)")
	}

	// The web root has a finding of its own: ignoring it must not hide the
	// files of the content directory.
	visitHtaccess(filepath.Join(site.WebRoot, ".htaccess"))
	rootFindings := report()
	htaccess = nil
	if site.ContentDir == "" {
		problems := []string{"content directory unknown: themes and plugins not checked"}
		if g := reviewer.gap(); g != "" {
			problems = append(problems, g)
		}
		return rootFindings, errors.New(strings.Join(problems, "; "))
	}
	cache := loadFileCache(c.cachePath(site), c.cacheVersion())
	// A failure to save only means the next scan reads every file again.
	defer cache.save()
	uploads := filepath.Join(site.ContentDir, "uploads")
	plugins := filepath.Join(site.ContentDir, "plugins")

	// skipped is the directory being walked only for its .htaccess files,
	// which work there as anywhere else ("" = none).
	skipped := ""
	var (
		// Files on which the rules failed, and why the first did.
		ruleFailures int
		ruleFailure  string
		spent        time.Duration
	)
	visit := func(path string, d fs.DirEntry, err error) error {
		if skipped != "" && !strings.HasPrefix(path+string(filepath.Separator), skipped) {
			skipped = ""
		}
		if err != nil {
			if skipped != "" && errors.Is(err, fs.ErrNotExist) {
				return nil // caches change during the scan
			}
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
			if path == uploads {
				return fs.SkipDir
			}
			if skipped == "" && (skipContentDirs[d.Name()] ||
				(filepath.Dir(path) == plugins && securityPlugins[d.Name()])) {
				skipped = path + string(filepath.Separator)
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if name == ".htaccess" {
			if d.Type().IsRegular() || d.Type()&fs.ModeSymlink != 0 {
				visitHtaccess(path)
			}
			return nil
		}
		if skipped != "" {
			return nil
		}
		isJS := strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".mjs")
		if !d.Type().IsRegular() || !(isPHP(name) || isJS) {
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
			if isJS {
				result = matchJSFile(data)
			} else {
				result = matchPHPFile(data)
			}
			if result == "" {
				if result, err = c.matchRules(ctx, &spent, data, info.Size()); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					// Not cached: the next scan tries again.
					if ruleFailures++; ruleFailures == 1 {
						ruleFailure = path + ": " + err.Error()
					}
					return nil
				}
			}
			cache.put(path, key, result)
		}
		if result != "" {
			sev, k, msg := c.describe(result)
			hits = append(hits, k.named(path).of(findings.Finding{
				Severity: sev, Check: c.ID(), Site: site.WebRoot, Path: path, Message: msg,
			}))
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

	if err == nil {
		err = ctx.Err()
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })
	summary := base
	summary.Severity = findings.Critical
	out := append(rootFindings, report()...)
	out = append(out, capFindings(hits, summary, "more files with malware signatures")...)
	if err != nil {
		return out, err
	}
	var problems []string
	if unreadable > 0 {
		problems = append(problems, fmt.Sprintf("%d files or directories could not be read", unreadable))
	}
	if g := reviewer.gap(); g != "" {
		problems = append(problems, g)
	}
	if ruleFailures > 0 {
		problems = append(problems, fmt.Sprintf("%d files checked only with the built-in signatures, the malware rules failed (%s)", ruleFailures, ruleFailure))
	}
	if c.rulesErr != nil {
		what := "some malware rules not loaded: "
		if c.rules == nil {
			what = "malware rules not loaded, only the built-in signatures were checked: "
		}
		problems = append(problems, what+c.rulesErr.Error())
	}
	if len(problems) > 0 {
		return out, errors.New(strings.Join(problems, "; "))
	}
	return out, nil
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

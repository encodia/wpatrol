package checks

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// SensitiveFiles looks for files that should not be where they are:
// database dumps, archives (often whole-site backups, wp-config.php
// included) and copies of the configuration that the web server would hand
// out as plain text.
//
// Everything under the web root can be requested from the web unless the
// web server denies it; protections in .htaccess files are ignored by
// nginx. Files are judged by name and location, and only a few are read
// (copies of the configuration, dumps inside plugins).
type SensitiveFiles struct{}

func (SensitiveFiles) ID() string { return "sensitive-files" }

// backupDirs are where backup plugins keep their archives, relative to the
// content directory. They protect them with an .htaccess file, which only
// Apache reads.
var backupDirs = map[string]string{
	"updraft":                               "UpdraftPlus",
	"ai1wm-backups":                         "All-in-One WP Migration",
	"backups-dup-lite":                      "Duplicator",
	"backups-dup-pro":                       "Duplicator Pro",
	"wpvividbackups":                        "WPvivid",
	"backup-db":                             "WP-DB-Backup",
	"backupwordpress":                       "BackUpWordPress",
	"uploads/backup-guard":                  "BackupGuard",
	"uploads/backupbuddy_backups":           "BackupBuddy",
	"uploads/wp-file-manager-pro/fm_backup": "WP File Manager",
	"uploads/wp-migrate-db":                 "WP Migrate",
}

// backupDirPrefixes are matched on the name of directories in uploads.
var backupDirPrefixes = map[string]string{"backwpup-": "BackWPup"}

// packageStores are directories of uploads where plugins keep the archives
// they distribute: plugin and theme packages served to Composer
// (SatisPress), products sold as downloads (WooCommerce, Easy Digital
// Downloads, Download Monitor). Archives there are meant to be downloaded,
// through the plugin.
var packageStores = map[string]string{
	"woocommerce_uploads": "WooCommerce",
	"edd":                 "Easy Digital Downloads",
	"dlm_uploads":         "Download Monitor",
}

// packageStorePrefixes are matched on the name of the directory in uploads.
var packageStorePrefixes = map[string]string{"satispress-": "SatisPress"}

// packageStore returns the plugin that owns the directory of uploads path
// is in, or "".
func packageStore(uploads, path string) string {
	rel, err := filepath.Rel(uploads, path)
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	if tool, ok := packageStores[first]; ok {
		return tool
	}
	for prefix, tool := range packageStorePrefixes {
		if strings.HasPrefix(first, prefix) {
			return tool
		}
	}
	return ""
}

// skipSensitiveDirs hold transient or generated files.
var skipSensitiveDirs = map[string]bool{
	".git": true, "node_modules": true, "cache": true, "wflogs": true,
	"upgrade": true, "upgrade-temp-backup": true,
}

var (
	archiveExts = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".zip", ".tar", ".tgz", ".tbz", ".tbz2", ".txz",
		".gz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".wpress", ".jpa", ".daf"}
	// backupFormats are only written by backup tools (All-in-One WP
	// Migration, Akeeba, Duplicator).
	backupFormats = map[string]bool{".wpress": true, ".jpa": true, ".daf": true}
	// webAssets are often served precompressed (style.css.gz, sitemap.xml.gz).
	webAssets = map[string]bool{".js": true, ".mjs": true, ".css": true, ".html": true, ".htm": true, ".svg": true,
		".json": true, ".xml": true, ".txt": true, ".map": true, ".ico": true, ".woff": true, ".woff2": true,
		".ttf": true, ".eot": true, ".wasm": true}
	// backupName tells site backups from the archives people upload to
	// share them (a catalogue, a press kit).
	// "wordpress" counts only as the whole name (wordpress.zip, the zipped
	// site): many plugins have it in their name.
	backupName = regexp.MustCompile(`^wordpress\.|(^|[^a-z])(backups?|bak|dump|db|database|sql|wp-?content|public_html|httpdocs|htdocs|webapps?)([^a-z]|$)`)
	// dumpMarkers are written at the start of a dump by mysqldump, MariaDB,
	// phpMyAdmin, Adminer and WP-CLI, or name WordPress tables.
	dumpMarkers = [][]byte{[]byte("-- mysql dump"), []byte("-- mariadb dump"), []byte("phpmyadmin sql dump"),
		[]byte("-- adminer"), []byte("_options`"), []byte("_usermeta`")}
	envSecret = regexp.MustCompile(`(?im)^\s*(export\s+)?[a-z0-9_]*(pass|secret|key|token|salt)[a-z0-9_]*\s*=\s*\S`)
)

// testDirs are the directories where libraries keep their tests.
var testDirs = map[string]bool{"test": true, "tests": true, "testenv": true, "testing": true, "fixtures": true, "__tests__": true, "spec": true}

// inTestDir tells whether a file is inside a test directory.
func inTestDir(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(path)), "/") {
		if testDirs[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

// fileKind classifies a file name (lower case).
type fileKind int

const (
	kindNone fileKind = iota
	kindDump
	kindArchive
	kindConfigCopy
	kindEnv
)

func classify(name string) (fileKind, string) {
	switch {
	case strings.Contains(name, "wp-config") && !strings.HasSuffix(name, ".php"):
		return kindConfigCopy, ""
	case name == ".env" || strings.HasPrefix(name, ".env."):
		for _, s := range []string{".example", ".sample", ".dist", ".template", ".tpl"} {
			if strings.HasSuffix(name, s) {
				return kindNone, ""
			}
		}
		return kindEnv, ""
	case strings.HasSuffix(name, ".sql") || strings.HasSuffix(name, ".mysql") || strings.Contains(name, ".sql."):
		return kindDump, ""
	}
	for _, ext := range archiveExts {
		if !strings.HasSuffix(name, ext) {
			continue
		}
		if ext == ".gz" || ext == ".bz2" || ext == ".xz" || ext == ".zst" {
			if webAssets[filepath.Ext(strings.TrimSuffix(name, ext))] {
				return kindNone, ""
			}
		}
		return kindArchive, ext
	}
	return kindNone, ""
}

func (s SensitiveFiles) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if site.WebRoot == "" {
		return nil, errors.New("web root unknown: sensitive files not checked")
	}
	var (
		out        []findings.Finding
		backups    = map[string][]string{} // backup directory -> files
		unreadable int
	)
	add := func(sev findings.Severity, k kind, path, msg string) {
		out = append(out, k.of(findings.Finding{Severity: sev, Check: s.ID(), Site: site.WebRoot, Path: path, Message: msg}))
	}

	webRoot := resolveDir(site.WebRoot)
	content := ""
	if site.ContentDir != "" {
		content = resolveDir(site.ContentDir)
	}
	var codeDirs, skipDirs []string
	if content != "" {
		for _, d := range []string{"plugins", "themes", "mu-plugins"} {
			codeDirs = append(codeDirs, filepath.Join(content, d))
		}
	}
	if site.CoreDir != "" {
		core := resolveDir(site.CoreDir)
		// Core-integrity reports anything foreign in these.
		skipDirs = append(skipDirs, filepath.Join(core, "wp-admin"), filepath.Join(core, "wp-includes"))
	}
	inCode := func(path string) bool {
		for _, d := range codeDirs {
			if strings.HasPrefix(path, d+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	backupDirOf := func(dir string) (string, string) {
		if content == "" {
			return "", ""
		}
		rel, err := filepath.Rel(content, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			return "", ""
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for i := len(parts); i > 0; i-- {
			if tool, ok := backupDirs[strings.Join(parts[:i], "/")]; ok {
				return filepath.Join(content, filepath.FromSlash(strings.Join(parts[:i], "/"))), tool
			}
		}
		if len(parts) >= 2 && parts[0] == "uploads" {
			for prefix, tool := range backupDirPrefixes {
				if strings.HasPrefix(strings.ToLower(parts[1]), prefix) {
					return filepath.Join(content, "uploads", parts[1]), tool
				}
			}
		}
		return "", ""
	}
	uploads := ""
	if content != "" {
		uploads = filepath.Join(content, "uploads")
	}

	var walk func(root string, inWeb bool) error
	visit := func(inWeb bool) fs.WalkDirFunc {
		return func(path string, d fs.DirEntry, err error) error {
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
				// Dependencies ship test fixtures and archives of their own.
				if skipSensitiveDirs[d.Name()] || d.Name() == "vendor" {
					return fs.SkipDir
				}
				for _, sd := range skipDirs {
					if path == sd {
						return fs.SkipDir
					}
				}
				if !inWeb && path == webRoot {
					return fs.SkipDir // walked separately
				}
				// Another WordPress installed in a subdirectory is a site of
				// its own.
				if inWeb && path != webRoot && (content == "" || !strings.HasPrefix(path, content)) {
					if _, err := os.Stat(filepath.Join(path, "wp-settings.php")); err == nil {
						return fs.SkipDir
					}
				}
				return nil
			}
			// The uploads directory of deployments is a link to shared/.
			if d.Type()&fs.ModeSymlink != 0 && path == uploads && inWeb {
				return walk(resolveDir(path), true)
			}
			if !d.Type().IsRegular() {
				return nil
			}
			kind, ext := classify(strings.ToLower(d.Name()))
			if kind == kindNone {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				unreadable++
				return nil
			}
			if info.Size() == 0 {
				return nil
			}
			size := humanSize(info.Size())

			if !inWeb {
				switch kind {
				case kindDump:
					add(findings.Low, projectDump, path, fmt.Sprintf("database dump (%s) left in the project: not reachable from the web, but a copy of the data that is easy to forget", size))
				case kindArchive:
					add(findings.Low, projectArchive, path, fmt.Sprintf("archive (%s) left in the project: not reachable from the web, but often a forgotten backup", size))
				}
				return nil
			}

			switch kind {
			case kindConfigCopy:
				if contains(path, []byte("db_password")) {
					add(findings.Critical, webConfigPass, path, "copy of wp-config.php served as plain text: the database password and the keys can be downloaded")
				} else {
					add(findings.High, webConfig, path, "copy of the configuration served as plain text")
				}
				return nil
			case kindEnv:
				data, err := readStart(path, 64<<10)
				if err != nil {
					unreadable++
					return nil
				}
				switch {
				case inCode(path) && inTestDir(path):
					// Shipped by a library for its own tests (e.g. credis'
					// testenv/.env in Redis Object Cache): the same for every
					// site, with no secret of this one.
					add(findings.Low, webEnvLibrary, path, ".env of the tests of a library, shipped with a plugin or theme: no secret of the site, but it can be downloaded unless the web server denies it")
				case envSecret.Match(data):
					add(findings.Critical, webEnvSecret, path, ".env file with passwords or keys inside the web root: it can be downloaded unless the web server denies it")
				case !inCode(path):
					add(findings.Medium, webEnv, path, ".env file inside the web root: it can be downloaded unless the web server denies it")
				}
				return nil
			}

			if dir, tool := backupDirOf(filepath.Dir(path)); dir != "" {
				backups[dir+"\x00"+tool] = append(backups[dir+"\x00"+tool], path)
				return nil
			}
			if inCode(path) {
				// Plugins and themes ship archives (demo content) and SQL
				// schemas; only real dumps are reported.
				if kind == kindDump && looksLikeDump(path) {
					add(findings.High, webDump, path, fmt.Sprintf("database dump (%s) inside the web root: it can be downloaded", size))
				}
				return nil
			}
			switch kind {
			case kindDump:
				add(findings.High, webDump, path, fmt.Sprintf("database dump (%s) inside the web root: it can be downloaded", size))
			case kindArchive:
				// Archives in uploads are often meant to be downloaded.
				if uploads != "" && strings.HasPrefix(path, uploads+string(filepath.Separator)) {
					if packageStore(uploads, path) != "" ||
						(!backupFormats[ext] && !backupName.MatchString(strings.ToLower(d.Name()))) {
						return nil
					}
				}
				add(findings.Medium, webArchive, path, fmt.Sprintf("archive (%s) inside the web root, often a site backup: it can be downloaded", size))
			}
			return nil
		}
	}
	walk = func(root string, inWeb bool) error {
		return filepath.WalkDir(root, visit(inWeb))
	}

	err := walk(webRoot, true)
	// Composer-based projects (Bedrock, Radicle) keep files outside the web
	// root too: not reachable, but still worth knowing about.
	if err == nil && site.ProjectRoot != "" {
		if proj := resolveDir(site.ProjectRoot); proj != webRoot && strings.HasPrefix(webRoot, proj+string(filepath.Separator)) {
			err = walk(proj, false)
		}
	}

	keys := make([]string, 0, len(backups))
	for k := range backups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		dir, tool, _ := strings.Cut(k, "\x00")
		n := len(backups[k])
		what := "1 backup"
		if n > 1 {
			what = fmt.Sprintf("%d backups", n)
		}
		add(findings.Low, webBackups.plus(tool), dir, fmt.Sprintf("%s made by %s inside the web root: they are protected only by an .htaccess file, which nginx ignores; make sure the web server denies this directory, or keep backups off the server", what, tool))
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	out = capFindings(out, findings.Finding{Severity: findings.Medium, Check: s.ID(), Site: site.WebRoot, Path: site.WebRoot}, "more dumps, archives or configuration copies")
	if err != nil {
		return out, err
	}
	if unreadable > 0 {
		return out, fmt.Errorf("%d files or directories could not be read", unreadable)
	}
	return out, nil
}

// looksLikeDump reads the start of a .sql file, decompressing gzip and
// bzip2, and looks for what dump tools write.
func looksLikeDump(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var r io.Reader = f
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".gz"):
		gz, err := gzip.NewReader(f)
		if err != nil {
			return false
		}
		defer gz.Close()
		r = gz
	case strings.HasSuffix(lower, ".bz2"):
		r = bzip2.NewReader(f)
	case strings.HasSuffix(lower, ".sql") || strings.HasSuffix(lower, ".mysql"):
	default:
		return false // other compressions: cannot tell, and rare in plugins
	}
	buf, _ := io.ReadAll(io.LimitReader(r, 64<<10))
	buf = bytes.ToLower(buf)
	for _, m := range dumpMarkers {
		if bytes.Contains(buf, m) {
			return true
		}
	}
	return false
}

func readStart(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// contains reports whether the first 256 KB of the file contain needle,
// case insensitively (needle in lower case).
func contains(path string, needle []byte) bool {
	data, err := readStart(path, 256<<10)
	return err == nil && bytes.Contains(bytes.ToLower(data), needle)
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

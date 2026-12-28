package checks

import (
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

// phpExtensions are extensions that a web server may execute as PHP.
var phpExtensions = map[string]bool{
	".php": true, ".phtml": true, ".pht": true, ".phar": true, ".phps": true,
	".php3": true, ".php4": true, ".php5": true, ".php7": true, ".php8": true,
}

func isPHP(name string) bool {
	return phpExtensions[strings.ToLower(filepath.Ext(name))]
}

// UploadsPHP looks for executable code in the uploads directory, where
// WordPress only ever stores media.
type UploadsPHP struct {
	// dir keeps, per site, whether the head of each media file hides PHP
	// code, so that unchanged files are not read again ("" = none). PHP
	// files, .htaccess and other files with findings of their own are
	// always read.
	dir string
}

// NewUploadsPHP returns the uploads check, caching its results in the state
// directory of env.
func NewUploadsPHP(env *Env) *UploadsPHP {
	u := &UploadsPHP{}
	if env != nil && env.StateDir != "" {
		u.dir = filepath.Join(env.StateDir, "uploads-cache")
	}
	return u
}

// Close removes the caches of sites not scanned for a month.
func (u UploadsPHP) Close() error {
	pruneCaches(u.dir)
	return nil
}

// sniff reports whether a media file hides PHP code, from the cache when the
// file has not changed since it was read.
func sniff(cache *fileCache, path string, d fs.DirEntry) (bool, error) {
	info, err := d.Info()
	if err != nil {
		return false, err
	}
	key := fileKeyOf(info)
	if v, ok := cache.get(path, key); ok {
		return v == "php", nil
	}
	found, err := startsWithPHP(path)
	if err != nil {
		return false, err
	}
	result := ""
	if found {
		result = "php"
	}
	cache.put(path, key, result)
	return found, nil
}

func (UploadsPHP) ID() string { return "uploads-php" }

func (u UploadsPHP) Run(_ context.Context, site discovery.Site) ([]findings.Finding, error) {
	if site.ContentDir == "" {
		return nil, errors.New("content directory unknown: uploads not checked")
	}
	dir := filepath.Join(site.ContentDir, "uploads")
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	// Deployment tools (Deployer, Capistrano) link uploads to a shared
	// directory, and WalkDir does not follow a link, not even as its root.
	dir = resolveDir(dir)

	cache := loadFileCache(siteCachePath(u.dir, site.WebRoot), uploadsCacheVersion)
	defer cache.save()

	var (
		phpFiles, hidden, disguised, infos []findings.Finding
		malwareHtaccess                    []string
		unreadable                         int
	)
	add := func(sev findings.Severity, path, msg string) findings.Finding {
		return findings.Finding{Severity: sev, Check: u.ID(), Site: site.WebRoot, Path: path, Message: msg}
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name := strings.ToLower(d.Name())
		switch {
		case isPHP(name):
			benign, err := benignPHP(path)
			switch {
			case err != nil:
				unreadable++
			case benign:
			case knownUploadsFile(path) != "":
				if dangerous, err := fileContainsDangerous(path); err != nil {
					unreadable++
				} else if dangerous {
					phpFiles = append(phpFiles, add(findings.High, path, knownUploadsFile(path)+" containing suspicious code (eval, system, base64_decode...)"))
				} else {
					infos = append(infos, add(findings.Info, path, knownUploadsFile(path)+": custom code by design, review it now and then"))
				}
			default:
				phpFiles = append(phpFiles, add(findings.High, path, "PHP file in the uploads directory"))
			}
		case name == ".user.ini" || name == "php.ini":
			phpFiles = append(phpFiles, add(findings.High, path, "PHP configuration file in uploads: it can load code on every request (auto_prepend_file)"))
		case name == ".htaccess":
			enables, err := htaccessEnablesPHP(path)
			if data, rerr := readSmall(path, 256<<10); rerr == nil && malwareAllowList(data) != nil {
				malwareHtaccess = append(malwareHtaccess, path)
				return nil
			}
			if err != nil {
				unreadable++
			} else if enables {
				phpFiles = append(phpFiles, add(findings.High, path, ".htaccess in uploads makes the web server execute PHP"))
			}
		case strings.Contains(name, ".php."):
			hidden = append(hidden, add(findings.Medium, path, "file name hides a PHP extension"))
		default:
			found, err := sniff(cache, path, d)
			if err != nil {
				unreadable++
			} else if found {
				disguised = append(disguised, add(findings.Critical, path, "PHP code hidden in a file with a non-PHP extension"))
			}
		}
		return nil
	})

	var out []findings.Finding
	// The malware writes its .htaccess in every directory: one finding.
	switch n := len(malwareHtaccess); {
	case n == 1:
		out = append(out, add(findings.Critical, malwareHtaccess[0], ".htaccess allows only a list of PHP files: the signature of known malware"))
	case n > 1:
		sort.Strings(malwareHtaccess)
		out = append(out, add(findings.Critical, malwareHtaccess[0],
			fmt.Sprintf("%d .htaccess files in uploads allow only a list of PHP files: the signature of known malware", n)))
	}
	out = append(out, capFindings(disguised, add(findings.Critical, dir, ""), "more files with hidden PHP code in uploads")...)
	out = append(out, capFindings(phpFiles, add(findings.High, dir, ""), "more PHP files in uploads")...)
	out = append(out, capFindings(hidden, add(findings.Medium, dir, ""), "more files hiding a PHP extension in uploads")...)
	out = append(out, infos...)

	if err != nil {
		return out, err
	}
	if unreadable > 0 {
		return out, fmt.Errorf("%d files or directories in uploads could not be read", unreadable)
	}
	return out, nil
}

// enablePHP matches Apache directives that hand files to the PHP engine.
// Only the handler or type name counts: "AddHandler cgi-script .php" with
// "Options -ExecCGI" is the snippet (used by Wordfence, among others) that
// DISABLES PHP in uploads.
var enablePHP = regexp.MustCompile(`(?im)^\s*(AddHandler|SetHandler|AddType|ForceType)\s+["']?[^\s"']*(php|x-httpd)`)

// htaccessEnablesPHP reports whether an .htaccess file turns on PHP
// execution, the usual way to run a payload uploaded as an image. An
// .htaccess that blocks PHP (common hardening) is fine.
func htaccessEnablesPHP(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return false, err
	}
	return enablePHP.Match(data), nil
}

// knownUploadsPHP are PHP files that plugins keep in uploads on purpose,
// holding code written by the site's administrators.
var knownUploadsPHP = map[string]string{
	"wpallimport/functions.php": "WP All Import custom functions file",
}

func knownUploadsFile(path string) string {
	slash := filepath.ToSlash(path)
	for suffix, desc := range knownUploadsPHP {
		if strings.HasSuffix(slash, "/uploads/"+suffix) {
			return desc
		}
	}
	return ""
}

func fileContainsDangerous(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClassifySize))
	if err != nil {
		return false, err
	}
	return containsDangerous(data), nil
}

// resolveDir returns the target of dir when it is a symbolic link, so that
// it can be walked; otherwise (or if it cannot be resolved) dir itself.
func resolveDir(dir string) string {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}

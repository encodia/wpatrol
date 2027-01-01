package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	// dir keeps, per site, when the last complete check of uploads started
	// and the media files found hiding PHP code, so that files unchanged
	// since then are not read again ("" = none). PHP files, .htaccess and
	// other files with findings of their own are always read.
	dir string
	env *Env
}

// NewUploadsPHP returns the uploads check, keeping its state in the state
// directory of env.
func NewUploadsPHP(env *Env) *UploadsPHP {
	u := &UploadsPHP{env: env}
	if env != nil && env.StateDir != "" {
		u.dir = filepath.Join(env.StateDir, "uploads-state")
	}
	return u
}

// Close removes the state of sites not scanned for a month, and the
// per-file cache of 0.15.0, which grew with the number of files.
func (u UploadsPHP) Close() error {
	if u.dir != "" {
		os.RemoveAll(filepath.Join(filepath.Dir(u.dir), "uploads-cache"))
	}
	pruneCaches(u.dir)
	return nil
}

func (UploadsPHP) ID() string { return "uploads-php" }

func (u UploadsPHP) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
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

	state := loadUploadsState(siteCachePath(u.dir, site.WebRoot))
	started := time.Now()
	flagged := map[string]fileKey{}

	var (
		phpFiles, hidden, disguised, infos []findings.Finding
		htaccess                           []htaccessHit
		unreadable                         int
	)
	reviewer := newHtaccessReviewer(ctx, u.env, site)
	add := func(sev findings.Severity, k kind, path, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: u.ID(), Site: site.WebRoot, Path: path, Message: msg})
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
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
		name := strings.ToLower(d.Name())
		// Apache follows a linked .htaccess.
		if !d.Type().IsRegular() && !(name == ".htaccess" && d.Type()&fs.ModeSymlink != 0) {
			return nil
		}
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
					phpFiles = append(phpFiles, add(findings.High, uploadsKnownBad.named(path), path, knownUploadsFile(path)+" containing suspicious code (eval, system, base64_decode...)"))
				} else {
					infos = append(infos, add(findings.Info, uploadsKnown.named(path), path, knownUploadsFile(path)+": custom code by design, review it now and then"))
				}
			default:
				phpFiles = append(phpFiles, add(findings.High, uploadsPHP.named(path), path, "PHP file in the uploads directory"))
			}
		case name == ".user.ini" || name == "php.ini":
			phpFiles = append(phpFiles, add(findings.High, uploadsINI.named(path), path, "PHP configuration file in uploads: it can load code on every request (auto_prepend_file)"))
		case name == ".htaccess":
			// One finding per file, with everything found in it.
			v := reviewer.review(path)
			var msgs []string
			if v.enablesPHP {
				v.severity = max(v.severity, findings.High)
				msgs = append(msgs, ".htaccess in uploads makes the web server execute PHP")
			}
			if v.threats != "" {
				msgs = append(msgs, v.threats)
			}
			if v.allowList || len(msgs) > 0 {
				htaccess = append(htaccess, htaccessHit{path: path, verdict: v, message: strings.Join(msgs, "; ")})
			}
		case strings.Contains(name, ".php."):
			hidden = append(hidden, add(findings.Medium, uploadsHidden.named(path), path, "file name hides a PHP extension"))
		default:
			found, err := state.sniff(path, d, flagged)
			if err != nil {
				unreadable++
			} else if found {
				disguised = append(disguised, add(findings.Critical, uploadsDisguise.named(path), path, "PHP code hidden in a file with a non-PHP extension"))
			}
		}
		return nil
	})

	if err == nil {
		err = ctx.Err()
	}

	var out []findings.Finding
	out = append(out, reportHtaccess(htaccess, add(findings.High, noKind, dir, ""), ".htaccess allows only a list of PHP files: the signature of known malware",
		"%d .htaccess files in uploads allow only a list of PHP files: the signature of known malware")...)
	out = append(out, capFindings(disguised, add(findings.Critical, noKind, dir, ""), "more files with hidden PHP code in uploads")...)
	out = append(out, capFindings(phpFiles, add(findings.High, noKind, dir, ""), "more PHP files in uploads")...)
	out = append(out, capFindings(hidden, add(findings.Medium, noKind, dir, ""), "more files hiding a PHP extension in uploads")...)
	out = append(out, infos...)

	// Only a complete walk moves the mark: files that could not be read
	// are read again next time. The .htaccess files always are.
	state.save(err == nil && unreadable == 0, started, flagged)

	if err != nil {
		return out, err
	}
	var problems []string
	if unreadable > 0 {
		problems = append(problems, fmt.Sprintf("%d files or directories in uploads could not be read", unreadable))
	}
	if g := reviewer.gap(); g != "" {
		problems = append(problems, g)
	}
	if len(problems) > 0 {
		return out, errors.New(strings.Join(problems, "; "))
	}
	return out, nil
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

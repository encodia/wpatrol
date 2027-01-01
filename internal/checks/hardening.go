package checks

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// Hardening reports settings that are not a compromise but make one easier
// or worse: errors shown to visitors, debug logs readable from the web,
// the file editor of the dashboard, example or shared secret keys,
// repositories in the web root, dangerous PHP settings.
type Hardening struct {
	// keySites maps an AUTH_KEY to the sites using it.
	keySites map[string][]string
}

func (c *Hardening) ID() string { return "hardening" }

// secretKeys are the keys and salts of wp-config.php.
var secretKeys = []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"}

// placeholderKeys are the values of the sample configurations.
var placeholderKeys = map[string]bool{"put your unique phrase here": true, "generateme": true}

// UseSites finds the secret keys shared by several sites.
func (c *Hardening) UseSites(sites []discovery.Site) {
	c.keySites = map[string][]string{}
	for _, s := range sites {
		consts, err := wpdb.Constants(s)
		if err != nil {
			continue
		}
		if k := consts["AUTH_KEY"]; k.Known && k.Value != "" && !placeholderKeys[strings.ToLower(k.Value)] {
			c.keySites[k.Value] = append(c.keySites[k.Value], s.Name)
		}
	}
}

func (c *Hardening) Run(_ context.Context, site discovery.Site) ([]findings.Finding, error) {
	add := func(sev findings.Severity, k kind, path, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Path: path, Message: msg})
	}
	var out []findings.Finding
	config := ""
	if len(site.ConfigFiles) > 0 {
		config = site.ConfigFiles[0]
	}
	consts, err := wpdb.Constants(site)
	if err == nil {
		// Errors shown to visitors: WP_DEBUG_DISPLAY defaults to true.
		display, defined := consts["WP_DEBUG_DISPLAY"]
		if consts["WP_DEBUG"].On() && (!defined || display.On()) {
			out = append(out, add(findings.Medium, debugShown, config, "WP_DEBUG is on and errors are shown to visitors (WP_DEBUG_DISPLAY is not false): they reveal paths and details of the site. In production set WP_DEBUG to false, or WP_DEBUG_DISPLAY to false"))
		}
		// The theme and plugin editor of the dashboard.
		// (A value that cannot be read is given the benefit of the doubt.)
		edit, defined := consts["DISALLOW_FILE_EDIT"]
		if !consts["DISALLOW_FILE_MODS"].On() && (!defined || (edit.Known && !edit.On())) {
			out = append(out, add(findings.Low, fileEditor, config, "DISALLOW_FILE_EDIT is not set: whoever gets an administrator account can write PHP code from the theme and plugin editor of the dashboard. Add define('DISALLOW_FILE_EDIT', true)"))
		}
		// Secret keys.
		var placeholders []string
		for _, k := range secretKeys {
			if v := consts[k]; v.Known && placeholderKeys[strings.ToLower(strings.TrimSpace(v.Value))] {
				placeholders = append(placeholders, k)
			}
		}
		if len(placeholders) > 0 {
			out = append(out, add(findings.High, exampleKeys, config, fmt.Sprintf("secret keys left at their example value (%s): login cookies can be forged. Generate new ones at https://api.wordpress.org/secret-key/1.1/salt/",
				strings.Join(placeholders, ", "))))
		}
		if k := consts["AUTH_KEY"]; k.Known && len(c.keySites[k.Value]) > 1 {
			others := []string{}
			for _, n := range c.keySites[k.Value] {
				if n != site.Name {
					others = append(others, n)
				}
			}
			sort.Strings(others)
			out = append(out, add(findings.Medium, sharedKeys, config, fmt.Sprintf("same secret keys as %s (a copied configuration): give every site its own keys, from https://api.wordpress.org/secret-key/1.1/salt/",
				strings.Join(others, ", "))))
		}
		// Debug log in the web root.
		logPath := ""
		switch v := consts["WP_DEBUG_LOG"]; {
		case v.Known && v.Value != "" && v.Value != "1" && v.Value != "0":
			logPath = v.Value
		case site.ContentDir != "":
			logPath = filepath.Join(site.ContentDir, "debug.log")
		}
		if logPath != "" && strings.HasPrefix(logPath, site.WebRoot+string(filepath.Separator)) {
			if info, err := os.Stat(logPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
				out = append(out, add(findings.Medium, debugLog, logPath, fmt.Sprintf("debug log (%s) inside the web root: it can be downloaded, and holds paths, queries and sometimes personal data. Delete it, and set WP_DEBUG_LOG to a path outside the web root",
					humanSize(info.Size()))))
			}
		}
	}

	// Repositories in the web root.
	for _, vcs := range []string{".git", ".svn", ".hg"} {
		p := filepath.Join(site.WebRoot, vcs)
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			out = append(out, add(findings.Medium, repoDirectory.about(vcs), p, vcs+" directory in the web root: the code and its history can be downloaded unless the web server blocks it. Deploy without it, or deny access to it"))
		}
	}

	// PHP settings in the web root.
	for _, name := range []string{".user.ini", "php.ini"} {
		p := filepath.Join(site.WebRoot, name)
		seen := map[string]bool{} // a setting can be repeated
		for _, s := range dangerousINI(p) {
			if !seen[s.kind.key] {
				seen[s.kind.key] = true
				out = append(out, add(s.sev, s.kind, p, s.msg))
			}
		}
	}
	return out, nil
}

type iniFinding struct {
	sev  findings.Severity
	kind kind
	msg  string
}

// dangerousINI reads PHP settings that weaken a site.
func dangerousINI(path string) []iniFinding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []iniFinding
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		on := v == "1" || v == "on" || v == "true" || v == "yes"
		switch {
		case k == "allow_url_include" && on:
			out = append(out, iniFinding{findings.High, iniInclude, "allow_url_include is on: PHP can include code from remote addresses, which turns many vulnerabilities into remote code execution"})
		case k == "display_errors" && on:
			out = append(out, iniFinding{findings.Medium, iniErrors, "display_errors is on: errors with paths and details are shown to visitors"})
		case k == "auto_prepend_file" || k == "auto_append_file":
			if v != "" && v != "none" && !strings.Contains(v, "wordfence-waf.php") {
				out = append(out, iniFinding{findings.High, iniPrepend.about(k).plus(k + " " + v), fmt.Sprintf("%s runs %s on every request: check that it is yours (a known way to keep malware running)", k, v)})
			}
		}
	}
	return out
}

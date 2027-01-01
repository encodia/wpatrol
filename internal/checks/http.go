package checks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// Reviewer is a check that reviews what the earlier checks found on a site:
// it is given their findings and returns them, changed where needed, with
// its own.
type Reviewer interface {
	Review(ctx context.Context, site discovery.Site, earlier []findings.Finding) ([]findings.Finding, error)
}

// HTTPCheck asks the web server what it really serves: the other checks
// judge files by name and location, but an .htaccess protection works with
// Apache only, and a rule of nginx can deny what looks exposed.
//
// It is off by default. It only sends GET requests, a few per site, one at a
// time, and never to anything that changes the site: the files reported by
// sensitive-files and hardening, a missing .php file in uploads and the
// uploads directory. With probes it also requests xmlrpc.php, the users of
// the REST API and ?author=1, which fail2ban filters and firewall plugins
// take for an attack: from a server checking its own sites, they can get
// its own address banned.
type HTTPCheck struct {
	client    *http.Client
	userAgent string
	probes    bool
	// pause is the wait before each request.
	pause time.Duration
	// siteURL returns the address of a site (home of the main site); it
	// reads the database, replaced in tests.
	siteURL func(ctx context.Context, site discovery.Site) (string, error)
}

// maxVerified bounds the files requested per site.
const maxVerified = 20

// NewHTTPCheck returns the check, or nil when it is not enabled.
func NewHTTPCheck(env *Env) *HTTPCheck {
	if !env.HTTPChecks {
		return nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if env.HTTPConnectTo != "" {
		// The name of the site stays in the Host header and in TLS.
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		to := env.HTTPConnectTo
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(to, port))
		}
		tr.Proxy = nil
	}
	return &HTTPCheck{
		client: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
			// A redirect (to the login, to the home page) means the file is
			// not served.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		userAgent: env.userAgent(),
		probes:    env.HTTPProbes,
		pause:     200 * time.Millisecond,
		siteURL:   homeURL,
	}
}

func (*HTTPCheck) ID() string { return "http" }

func (h *HTTPCheck) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	return h.Review(ctx, site, nil)
}

// homeURL returns the address of the main site: WP_HOME when the
// configuration defines it, otherwise the home option of the database.
func homeURL(ctx context.Context, site discovery.Site) (string, error) {
	if home, _ := configuredHome(site); home != "" {
		return home, nil
	}
	urls, err := SiteURLs(ctx, site)
	if err != nil {
		return "", err
	}
	if u := urls["1/home"]; u != "" {
		return u, nil
	}
	return urls["1/siteurl"], nil
}

// configuredHome returns WP_HOME ("" when the configuration does not say it),
// and whether the site is a network. As WordPress does, WP_HOME wins over
// the database: Bedrock and Radicle define it from .env, and the option may
// still hold the address of an earlier environment.
func configuredHome(site discovery.Site) (home string, network bool) {
	consts, err := wpdb.Constants(site)
	if err != nil {
		return "", false
	}
	if c := consts["WP_HOME"]; c.Known {
		home = strings.TrimSpace(c.Value)
	}
	return home, consts["MULTISITE"].On()
}

type httpAnswer struct {
	status   int
	ctype    string
	location string
	body     []byte
}

func (h *HTTPCheck) get(ctx context.Context, u string, partial bool) (httpAnswer, error) {
	if h.pause > 0 {
		select {
		case <-time.After(h.pause):
		case <-ctx.Done():
			return httpAnswer{}, ctx.Err()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return httpAnswer{}, err
	}
	req.Header.Set("User-Agent", h.userAgent)
	// The bytes as stored, to compare them with the files.
	req.Header.Set("Accept-Encoding", "identity")
	if partial {
		req.Header.Set("Range", "bytes=0-1023")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return httpAnswer{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return httpAnswer{status: resp.StatusCode, ctype: resp.Header.Get("Content-Type"), location: resp.Header.Get("Location"), body: body}, nil
}

// served tells whether a file was handed out: a page (a 404 of the theme
// answered with 200, a login form) is not the file.
func (a httpAnswer) served() bool {
	if a.status != http.StatusOK && a.status != http.StatusPartialContent {
		return false
	}
	start := bytes.ToLower(bytes.TrimSpace(a.body))
	isPage := bytes.HasPrefix(start, []byte("<!doctype html")) || bytes.HasPrefix(start, []byte("<html"))
	return !(isPage && strings.HasPrefix(strings.ToLower(a.ctype), "text/html"))
}

// denied tells whether the web server refused the file; other answers (an
// error of the server) say nothing.
func (a httpAnswer) denied() bool {
	switch {
	case a.status >= 300 && a.status < 400, a.status == 401, a.status == 403, a.status == 404, a.status == 410:
		return true
	}
	return (a.status == http.StatusOK || a.status == http.StatusPartialContent) && !a.served()
}

func (h *HTTPCheck) Review(ctx context.Context, site discovery.Site, earlier []findings.Finding) ([]findings.Finding, error) {
	home, err := h.siteURL(ctx, site)
	if err != nil {
		return earlier, fmt.Errorf("site address unknown: %w", err)
	}
	base, err := url.Parse(strings.TrimSpace(home))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return earlier, fmt.Errorf("site address %q cannot be used", home)
	}
	base.RawQuery, base.Fragment = "", ""

	// Make sure the address serves this installation: otherwise "not
	// served" would mean nothing (the domain may point to another server).
	switch ok, protected, why, err := h.sameSite(ctx, site, base); {
	case protected:
		return earlier, nil // behind a password: nothing is public
	case err != nil:
		return earlier, err
	case !ok:
		return earlier, fmt.Errorf("%s does not serve this installation (%s): HTTP checks skipped", base, why)
	}

	out := make([]findings.Finding, 0, len(earlier)+4)
	var failures []string
	verified := 0
	for _, f := range earlier {
		target := h.target(site, f)
		if target == "" || verified >= maxVerified {
			out = append(out, f)
			continue
		}
		u := urlFor(site, base, target)
		if u == "" {
			out = append(out, f)
			continue
		}
		verified++
		a, err := h.get(ctx, u, true)
		switch {
		case err != nil:
			failures = append(failures, err.Error())
		case filepath.Base(target) == "HEAD" && a.served() && !reGitHead.Match(a.body):
			// Not the HEAD of a repository: nothing learnt.
		case a.served():
			f.Severity = max(f.Severity+1, findings.High)
			if f.Severity > findings.Critical {
				f.Severity = findings.Critical
			}
			f.Reason = "Anyone can download it: confirmed with a request."
			f.Message += fmt.Sprintf(" [confirmed: %s is downloadable]", u)
		case a.denied():
			f.Severity = findings.Low
			f.Reason = "The web server does not serve it, but it is still on the server."
			f.Message += fmt.Sprintf(" [the web server does not serve it (HTTP %d at %s): it is still a copy on the server to remove]", a.status, u)
		}
		out = append(out, f)
	}

	add := func(sev findings.Severity, k kind, msg string) {
		out = append(out, k.of(findings.Finding{Severity: sev, Check: h.ID(), Site: site.WebRoot, Message: msg}))
	}
	try := func(u string) (httpAnswer, bool) {
		a, err := h.get(ctx, u, false)
		if err != nil {
			failures = append(failures, err.Error())
			return a, false
		}
		return a, true
	}

	if uploads := uploadsURL(site, base); uploads != "" {
		// PHP in uploads: a request for a .php file that does not exist
		// reaches PHP-FPM when the web server sends every .php to it without
		// checking the file. Nothing is created.
		if a, ok := try(uploads + "wpatrol-" + randomHex() + ".php"); ok {
			b := string(bytes.TrimSpace(a.body))
			if strings.Contains(b, "No input file specified") || b == "File not found." {
				add(findings.Medium, httpPHP, fmt.Sprintf("requests for .php files in uploads reach PHP (%s answers %q): a PHP file uploaded there would run. Deny PHP in the uploads directory, and pass to PHP only files that exist (try_files $uri =404 in nginx)", uploads, b))
			}
		}
		if a, ok := try(uploads); ok && a.status == http.StatusOK && reIndexOf.Match(a.body) {
			add(findings.Medium, httpListing, fmt.Sprintf("directory listing is on: %s lists the uploaded files, private ones included. Turn off autoindex (nginx) or Options Indexes (Apache)", uploads))
		}
	}

	if h.probes {
		h.runProbes(base, try, add)
	}

	if len(failures) > 0 {
		return out, fmt.Errorf("%d HTTP requests failed: %s", len(failures), failures[0])
	}
	return out, nil
}

// runProbes checks XML-RPC and the enumeration of users.
func (h *HTTPCheck) runProbes(base *url.URL, try func(string) (httpAnswer, bool), add func(sev findings.Severity, k kind, msg string)) {
	if a, ok := try(join(base, "xmlrpc.php")); ok && a.status == http.StatusMethodNotAllowed && bytes.Contains(a.body, []byte("XML-RPC server accepts POST requests only")) {
		add(findings.Low, httpXMLRPC, "XML-RPC is on (xmlrpc.php): it allows trying many passwords in one request. Turn it off if no app or service uses it (Jetpack and the WordPress apps do)")
	}

	// User enumeration: the logins of administrators are half of what an
	// attacker needs.
	var users []string
	var how []string
	if a, ok := try(join(base, "") + "?rest_route=/wp/v2/users"); ok && a.status == http.StatusOK {
		var list []struct {
			Slug string `json:"slug"`
		}
		if json.Unmarshal(a.body, &list) == nil && len(list) > 0 {
			for _, u := range list {
				users = append(users, u.Slug)
			}
			how = append(how, "the REST API (/wp-json/wp/v2/users)")
		}
	}
	if a, ok := try(join(base, "") + "?author=1"); ok && a.status >= 300 && a.status < 400 {
		if m := reAuthor.FindStringSubmatch(a.location); m != nil {
			if s, err := url.PathUnescape(m[1]); err == nil && !inList(users, s) {
				users = append(users, s)
			}
			how = append(how, "?author=1")
		}
	}
	if len(users) > 0 {
		sort.Strings(users)
		if len(users) > 5 {
			users = append(users[:5], "…")
		}
		add(findings.Low, httpUsers, fmt.Sprintf("user names can be listed through %s: %s. They are often the logins: use strong passwords and two-factor authentication, or block the enumeration",
			strings.Join(how, " and "), strings.Join(users, ", ")))
	}
}

var (
	reGitHead = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40})`)
	reIndexOf = regexp.MustCompile(`(?i)<title>\s*index of /|<h1>\s*index of /`)
	reAuthor  = regexp.MustCompile(`/author/([^/?#]+)`)
)

func inList[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func randomHex() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// target is the file to request to verify a finding, or "".
func (h *HTTPCheck) target(site discovery.Site, f findings.Finding) string {
	if f.Path == "" || filepath.Clean(f.Path) == filepath.Clean(site.WebRoot) {
		return ""
	}
	switch f.Check {
	case "sensitive-files":
		info, err := os.Stat(f.Path)
		if err != nil {
			return ""
		}
		if info.IsDir() {
			return firstSensitive(f.Path) // a directory of backups
		}
		// A copy of the configuration with the password is critical
		// already: its content is not worth a trip over the network.
		if f.Severity == findings.Critical && strings.Contains(strings.ToLower(filepath.Base(f.Path)), "wp-config") {
			return ""
		}
		return f.Path
	case "hardening":
		switch filepath.Base(f.Path) {
		case ".git":
			return filepath.Join(f.Path, "HEAD")
		}
		if strings.HasSuffix(f.Path, ".log") {
			return f.Path
		}
	}
	return ""
}

// firstSensitive returns a dump or an archive in dir.
func firstSensitive(dir string) string {
	found, n := "", 0
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if n++; err != nil || found != "" || n > 2000 {
			return fs.SkipAll
		}
		if d.Type().IsRegular() {
			if kind, _ := classify(strings.ToLower(d.Name())); kind != kindNone {
				if info, err := d.Info(); err == nil && info.Size() > 0 {
					found = path
					return fs.SkipAll
				}
			}
		}
		return nil
	})
	return found
}

// urlFor maps a file under the web root to its address, "" when it is not
// under the web root. Uploads may be a link to a shared directory.
func urlFor(site discovery.Site, base *url.URL, path string) string {
	type root struct{ dir, prefix string }
	var roots []root
	if site.ContentDir != "" {
		if rel, err := filepath.Rel(site.WebRoot, site.ContentDir); err == nil && !strings.HasPrefix(rel, "..") {
			up := filepath.Join(site.ContentDir, "uploads")
			roots = append(roots, root{resolveDir(up), filepath.ToSlash(filepath.Join(rel, "uploads"))})
		}
	}
	roots = append(roots, root{site.WebRoot, ""}, root{resolveDir(site.WebRoot), ""})
	for _, r := range roots {
		rel, err := filepath.Rel(r.dir, path)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if r.prefix != "" {
			rel = r.prefix + "/" + rel
		}
		return join(base, rel)
	}
	return ""
}

// uploadsURL is the address of the uploads directory, with a final "/".
func uploadsURL(site discovery.Site, base *url.URL) string {
	if site.ContentDir == "" {
		return ""
	}
	rel, err := filepath.Rel(site.WebRoot, site.ContentDir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	return join(base, filepath.ToSlash(filepath.Join(rel, "uploads"))) + "/"
}

func join(base *url.URL, rel string) string {
	u := *base
	u.Path = strings.TrimSuffix(base.Path, "/") + "/" + rel
	u.RawPath = ""
	return u.String()
}

// sameSite downloads the stylesheet of up to three themes and compares it
// with the file. protected is set when the site asks for a password.
func (h *HTTPCheck) sameSite(ctx context.Context, site discovery.Site, base *url.URL) (ok, protected bool, why string, err error) {
	if site.ContentDir == "" {
		return false, false, "", errors.New("content directory unknown: HTTP checks skipped")
	}
	sheets, _ := filepath.Glob(filepath.Join(site.ContentDir, "themes", "*", "style.css"))
	if len(sheets) > 3 {
		sheets = sheets[:3]
	}
	var lastErr error
	why = "no theme stylesheet to compare"
	for _, s := range sheets {
		local, err := readStart(s, 1024)
		if err != nil || len(local) == 0 {
			continue
		}
		u := urlFor(site, base, s)
		if u == "" {
			continue
		}
		a, err := h.get(ctx, u, true)
		if err != nil {
			lastErr = err
			continue
		}
		if a.status == http.StatusUnauthorized {
			return false, true, "", nil
		}
		if (a.status == http.StatusOK || a.status == http.StatusPartialContent) && len(a.body) > 0 &&
			bytes.HasPrefix(a.body, local[:min(len(local), len(a.body))]) {
			return true, false, "", nil
		}
		why = mismatchReason(base, u, a)
	}
	if lastErr != nil {
		return false, false, "", fmt.Errorf("%s cannot be reached: %w", base, lastErr)
	}
	return false, false, why, nil
}

// mismatchReason says why the stylesheet at u did not match the file on
// disk. A redirect from http:// to the same address in https:// means that
// the site is served in https while WordPress keeps http:// as its address.
func mismatchReason(base *url.URL, u string, a httpAnswer) string {
	switch {
	case a.status >= 300 && a.status < 400:
		why := fmt.Sprintf("%s answered %d to %s", u, a.status, a.location)
		if to, err := url.Parse(a.location); err == nil && base.Scheme == "http" && to.Scheme == "https" &&
			strings.EqualFold(to.Hostname(), base.Hostname()) && to.Path == strings.TrimPrefix(u, base.Scheme+"://"+base.Host) {
			why += "; the site address in WordPress (WP_HOME in the configuration, or home in Settings → General) is http://, but the site is served in https: update it to https://"
		}
		return why
	case a.status != http.StatusOK && a.status != http.StatusPartialContent:
		return fmt.Sprintf("%s answered %d", u, a.status)
	}
	return u + " differs from the file on disk"
}

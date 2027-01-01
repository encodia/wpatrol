package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// fakeWebServer serves root like nginx with a few rules, and answers like
// WordPress and PHP-FPM; requests are recorded.
func fakeWebServer(t *testing.T, root string, deny []string, phpUploads, listing bool, requests *[]string) *httptest.Server {
	t.Helper()
	files := http.FileServer(http.Dir(root))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests = append(*requests, r.Method+" "+r.URL.RequestURI())
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s request", r.Method)
		}
		p := r.URL.Path
		for _, d := range deny {
			if strings.HasPrefix(p, d) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		switch {
		case p == "/xmlrpc.php":
			w.WriteHeader(http.StatusMethodNotAllowed)
			w.Write([]byte("XML-RPC server accepts POST requests only."))
		case p == "/" && r.URL.Query().Get("rest_route") == "/wp/v2/users":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"id":1,"slug":"admin-site"},{"id":2,"slug":"editor"}]`))
		case p == "/" && r.URL.Query().Get("author") == "1":
			http.Redirect(w, r, "/author/admin-site/", http.StatusMovedPermanently)
		case strings.HasSuffix(p, ".php"):
			if phpUploads {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte("File not found.\n"))
				return
			}
			http.NotFound(w, r)
		case strings.HasSuffix(p, "/uploads/"):
			if listing {
				w.Write([]byte("<html><head><title>Index of /wp-content/uploads/</title></head></html>"))
				return
			}
			http.Error(w, "Forbidden", http.StatusForbidden)
		case strings.HasSuffix(p, "/missing.zip"):
			// The 404 page of the theme, answered with 200.
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.Write([]byte("<!DOCTYPE html><html><body>Not found</body></html>"))
		default:
			files.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPReview(t *testing.T) {
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	p := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	write(t, p("wp-content/themes/theme/style.css"), "/*\nTheme Name: Theme\n*/\nbody{}")
	write(t, p("dump.sql"), "-- MySQL dump 10.13")
	write(t, p("backup.tar.gz"), "\x1f\x8b archive")
	write(t, p("wp-content/updraft/backup_db.gz"), "\x1f\x8b")
	write(t, p("wp-content/debug.log"), "[12-Nov-2026] PHP Warning")
	write(t, p(".git/HEAD"), "ref: refs/heads/main\n")
	write(t, p("wp-config.php.bak"), "<?php define('DB_PASSWORD', 'x');")
	write(t, p("wp-content/uploads/2026/11/missing.zip"), "PK")
	site := discovery.Site{WebRoot: root, ContentDir: content}

	var requests []string
	srv := fakeWebServer(t, root, []string{"/backup.tar.gz", "/.git/"}, true, true, &requests)
	check := &HTTPCheck{client: srv.Client(), userAgent: "test", probes: true,
		siteURL: func(context.Context, discovery.Site) (string, error) { return srv.URL + "/", nil }}
	check.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	f := func(sev findings.Severity, check, path string) findings.Finding {
		return findings.Finding{Severity: sev, Check: check, Site: root, Path: path, Key: "k", Message: "m", Details: findings.Details{Title: "t", Reason: "r", Fix: "f"}}
	}
	earlier := []findings.Finding{
		f(findings.High, "sensitive-files", p("dump.sql")),
		f(findings.Medium, "sensitive-files", p("backup.tar.gz")),
		f(findings.Low, "sensitive-files", p("wp-content/updraft")),
		f(findings.Medium, "sensitive-files", p("wp-content/uploads/2026/11/missing.zip")),
		f(findings.Medium, "hardening", p("wp-content/debug.log")),
		f(findings.Medium, "hardening", p(".git")),
		f(findings.Low, "hardening", p("wp-config.php")),
		f(findings.Critical, "sensitive-files", p("wp-config.php.bak")),
		f(findings.Low, "sensitive-files", "/elsewhere/dump.sql"),
	}
	out, err := check.Review(context.Background(), site, earlier)
	identified(t, out)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		sev  findings.Severity
		path string
		msg  string
	}{
		{findings.Critical, p("dump.sql"), "confirmed"},
		{findings.Low, p("backup.tar.gz"), "does not serve it (HTTP 403"},
		{findings.High, p("wp-content/updraft"), "backup_db.gz is downloadable"},
		{findings.Low, p("wp-content/uploads/2026/11/missing.zip"), "does not serve it (HTTP 200"},
		{findings.High, p("wp-content/debug.log"), "confirmed"},
		{findings.Low, p(".git"), "does not serve it (HTTP 403"},
		{findings.Low, p("wp-config.php"), "m"},
		{findings.Critical, p("wp-config.php.bak"), "m"},
		{findings.Low, "/elsewhere/dump.sql", "m"},
	}
	for i, w := range want {
		g := out[i]
		if g.Severity != w.sev || g.Path != w.path || !strings.Contains(g.Message, w.msg) {
			t.Errorf("finding %d = %v %s %q, want %v %s …%s…", i, g.Severity, g.Path, g.Message, w.sev, w.path, w.msg)
		}
	}
	added := out[len(want):]
	var msgs []string
	for _, a := range added {
		if a.Check != "http" {
			t.Errorf("new finding from %s", a.Check)
		}
		msgs = append(msgs, a.Severity.String()+" "+a.Message)
	}
	joined := strings.Join(msgs, "\n")
	for _, s := range []string{"medium requests for .php files in uploads reach PHP", "medium directory listing is on",
		"low XML-RPC is on", "low user names can be listed through the REST API (/wp-json/wp/v2/users) and ?author=1: admin-site, editor"} {
		if !strings.Contains(joined, s) {
			t.Errorf("missing %q in:\n%s", s, joined)
		}
	}
	if len(added) != 4 {
		t.Errorf("%d findings added:\n%s", len(added), joined)
	}
	for _, r := range requests {
		if strings.Contains(r, "wp-config") {
			t.Errorf("unexpected request %s", r)
		}
	}
}

func TestHTTPReviewSafeDefaults(t *testing.T) {
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	write(t, filepath.Join(content, "themes", "theme", "style.css"), "/* Theme Name: Theme */")
	write(t, filepath.Join(root, "dump.sql"), "-- MySQL dump")
	site := discovery.Site{WebRoot: root, ContentDir: content}
	earlier := []findings.Finding{{Severity: findings.High, Check: "sensitive-files", Site: root, Path: filepath.Join(root, "dump.sql"), Key: "k", Message: "m", Details: findings.Details{Title: "t", Reason: "r", Fix: "f"}}}

	// The address serves another installation: nothing is lowered.
	other := t.TempDir()
	write(t, filepath.Join(other, "wp-content", "themes", "theme", "style.css"), "/* Theme Name: Other */")
	var requests []string
	srv := fakeWebServer(t, other, nil, false, false, &requests)
	check := &HTTPCheck{client: srv.Client(), userAgent: "test",
		siteURL: func(context.Context, discovery.Site) (string, error) { return srv.URL, nil }}
	out, err := check.Review(context.Background(), site, earlier)
	identified(t, out)
	if err == nil || !strings.Contains(err.Error(), "does not serve this installation") {
		t.Errorf("err = %v", err)
	}
	if len(out) != 1 || out[0] != earlier[0] {
		t.Errorf("findings changed: %+v", out)
	}
	if len(requests) != 1 {
		t.Errorf("requests after the failed comparison: %v", requests)
	}

	// Behind a password: nothing is public, nothing to report.
	locked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer locked.Close()
	check = &HTTPCheck{client: locked.Client(), userAgent: "test",
		siteURL: func(context.Context, discovery.Site) (string, error) { return locked.URL, nil }}
	if out, err := check.Review(context.Background(), site, earlier); err != nil || len(out) != 1 || out[0] != earlier[0] {
		t.Errorf("behind a password: %v %+v", err, out)
	}

	// A nginx that checks files and denies listing: nothing added.
	requests = nil
	srv = fakeWebServer(t, root, []string{"/dump.sql"}, false, false, &requests)
	check = &HTTPCheck{client: srv.Client(), userAgent: "test",
		siteURL: func(context.Context, discovery.Site) (string, error) { return srv.URL, nil }}
	out, err = check.Review(context.Background(), site, nil)
	identified(t, out)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out {
		if strings.Contains(f.Message, "PHP") || strings.Contains(f.Message, "listing") {
			t.Errorf("unexpected %s", f.Message)
		}
	}
}

func TestHTTPDisabledByDefault(t *testing.T) {
	for _, c := range Default(NewEnv()) {
		if c.ID() == "http" {
			t.Error("http check enabled by default")
		}
	}
	env := NewEnv()
	env.HTTPChecks = true
	if l := Default(env); l[len(l)-1].ID() != "http" {
		t.Error("http check not last")
	}
}

func TestURLFor(t *testing.T) {
	base, _ := url.Parse("https://example.com/blog/")
	site := discovery.Site{WebRoot: "/srv/www", ContentDir: "/srv/www/wp-content"}
	for path, want := range map[string]string{
		"/srv/www/dump.sql":                       "https://example.com/blog/dump.sql",
		"/srv/www/wp-content/uploads/a b/c#1.zip": "https://example.com/blog/wp-content/uploads/a%20b/c%231.zip",
		"/srv/www":            "",
		"/srv/other/dump.sql": "",
	} {
		if got := urlFor(site, base, path); got != want {
			t.Errorf("urlFor(%s) = %q, want %q", path, got, want)
		}
	}
}

// Without probes no request looks like an attack to fail2ban or a
// firewall plugin.
func TestHTTPNoProbesByDefault(t *testing.T) {
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	write(t, filepath.Join(content, "themes", "theme", "style.css"), "/* Theme Name: Theme */")
	site := discovery.Site{WebRoot: root, ContentDir: content}
	var requests []string
	srv := fakeWebServer(t, root, nil, true, true, &requests)
	env := NewEnv()
	env.HTTPChecks = true
	check := NewHTTPCheck(env)
	check.client, check.pause = srv.Client(), 0
	check.siteURL = func(context.Context, discovery.Site) (string, error) { return srv.URL, nil }
	out, err := check.Review(context.Background(), site, nil)
	identified(t, out)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range requests {
		if strings.Contains(r, "xmlrpc") || strings.Contains(r, "author=") || strings.Contains(r, "rest_route") {
			t.Errorf("probe sent: %s", r)
		}
	}
	if len(out) != 2 { // PHP in uploads, directory listing
		t.Errorf("findings: %+v", out)
	}
}

// A site served in https whose address in WordPress is still http://: the
// stylesheet is redirected, and the error says what to fix.
func TestHTTPReviewRedirectToHTTPS(t *testing.T) {
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	write(t, filepath.Join(content, "themes", "theme", "style.css"), "/* Theme Name: Theme */")
	site := discovery.Site{WebRoot: root, ContentDir: content}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer srv.Close()
	check := &HTTPCheck{client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		userAgent: "test", siteURL: func(context.Context, discovery.Site) (string, error) { return srv.URL, nil }}
	_, err := check.Review(context.Background(), site, nil)
	want := "/wp-content/themes/theme/style.css answered 301 to https://"
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "update it to https://") {
		t.Errorf("err = %v", err)
	}

	// Another kind of answer: just the status.
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer gone.Close()
	check.siteURL = func(context.Context, discovery.Site) (string, error) { return gone.URL, nil }
	if _, err := check.Review(context.Background(), site, nil); err == nil || !strings.Contains(err.Error(), "style.css answered 403") || strings.Contains(err.Error(), "update it") {
		t.Errorf("err = %v", err)
	}
}

// WP_HOME of the configuration wins over the database, as in WordPress:
// in Bedrock and Radicle it comes from .env.
func TestHomeURLFromConfig(t *testing.T) {
	proj := t.TempDir()
	write(t, filepath.Join(proj, "config", "application.php"), `<?php
use Roots\WPConfig\Config;
use function Env\env;
Config::define('WP_HOME', env('WP_HOME'));
Config::define('WP_SITEURL', env('WP_SITEURL'));
Config::apply();`)
	write(t, filepath.Join(proj, ".env"), "DB_NAME=x\nWP_HOME='https://staging.example.com'\nWP_SITEURL=\"${WP_HOME}/wp\"\n")
	site := discovery.Site{ProjectRoot: proj, WebRoot: filepath.Join(proj, "public"), ContentDir: filepath.Join(proj, "public", "content"),
		Layout: discovery.LayoutRadicle, ConfigFiles: []string{filepath.Join(proj, ".env")}}
	// No database here: the address must come from the configuration.
	if got, err := homeURL(context.Background(), site); err != nil || got != "https://staging.example.com" {
		t.Errorf("home = %q, %v", got, err)
	}

	// A classic wp-config.php with WP_HOME.
	root := t.TempDir()
	write(t, filepath.Join(root, "wp-config.php"), "<?php\ndefine( 'WP_HOME', 'https://www.example.org' );\n")
	classic := discovery.Site{ProjectRoot: root, WebRoot: root, ConfigFiles: []string{filepath.Join(root, "wp-config.php")}}
	if got, err := homeURL(context.Background(), classic); err != nil || got != "https://www.example.org" {
		t.Errorf("classic home = %q, %v", got, err)
	}
}

package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/vulns"
)

const feed = `{
 "a1": {"id": "a1", "title": "Unrestricted File Upload", "software": [{"type": "plugin", "slug": "contact-form-7",
   "affected_versions": {"x": {"from_version": "*", "from_inclusive": true, "to_version": "5.3.1", "to_inclusive": true}},
   "patched_versions": ["5.3.2"]}], "cvss": {"score": 9.8}, "cve": "CVE-2020-35489"},
 "a2": {"id": "a2", "title": "Stored XSS", "software": [{"type": "plugin", "slug": "contact-form-7",
   "affected_versions": {"x": {"from_version": "*", "from_inclusive": true, "to_version": "5.8.4", "to_inclusive": false}},
   "patched_versions": ["5.8.4"]}], "cvss": {"score": 6.4}},
 "t1": {"id": "t1", "title": "Remote Code Execution", "software": [{"type": "theme", "slug": "abandoned",
   "affected_versions": {"x": {"from_version": "*", "from_inclusive": true, "to_version": "*", "to_inclusive": true}},
   "patched_versions": []}], "cvss": null}
}`

func TestVulnerabilitiesCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(feed)) }))
	defer srv.Close()
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins", "contact-form-7", "wp-contact-form-7.php"), "<?php\n/*\nPlugin Name: Contact Form 7\nVersion: 5.3.1\n*/")
	write(t, filepath.Join(content, "themes", "abandoned", "style.css"), "/*\nTheme Name: Abandoned\nVersion: 2.0\n*/")
	write(t, filepath.Join(content, "plugins", "safe", "safe.php"), "<?php\n/*\nPlugin Name: Safe\nVersion: 1.0\n*/")

	env := &Env{StateDir: t.TempDir(), WordfenceKey: "k", WordfenceFeedURL: srv.URL}
	check := NewVulnerabilities(env)
	fs, err := check.Run(context.Background(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("findings:\n%s", messages(fs))
	}
	for _, f := range fs {
		switch {
		case strings.Contains(f.Message, "contact-form-7"):
			if f.Severity != findings.Critical || !strings.Contains(f.Message, "5.3.1 has 2 known vulnerabilities, the most severe: Unrestricted File Upload (CVE-2020-35489, CVSS 9.8)") ||
				!strings.Contains(f.Message, "Update to 5.8.4 or later.") {
				t.Errorf("plugin: %s %s", f.Severity, f.Message)
			}
		case strings.Contains(f.Message, "abandoned"):
			if f.Severity != findings.Medium || !strings.Contains(f.Message, "No fixed version") {
				t.Errorf("theme: %s %s", f.Severity, f.Message)
			}
		default:
			t.Errorf("unexpected: %s", f.Message)
		}
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, "vulnerabilities.gob")); err != nil {
		t.Error("the feed should be cached")
	}
	if NewVulnerabilities(&Env{}) != nil {
		t.Error("without a key the check is not created")
	}
}

func TestActiveState(t *testing.T) {
	a := active{known: true, plugins: map[string]bool{"akismet": true, "hello.php": true}, themes: map[string]bool{"child": true, "parent": true}}
	cases := []struct {
		sw     vulns.Software
		on, ok bool
	}{
		{vulns.Software{Kind: "plugin", Slug: "akismet", Path: "/p/akismet"}, true, true},
		{vulns.Software{Kind: "plugin", Slug: "hello-dolly", Path: "/p/hello.php"}, true, true},
		{vulns.Software{Kind: "plugin", Slug: "old", Path: "/p/old"}, false, true},
		{vulns.Software{Kind: "theme", Slug: "parent"}, true, true},
		{vulns.Software{Kind: "theme", Slug: "twentyten"}, false, true},
	}
	for _, c := range cases {
		if on, ok := a.state(c.sw); on != c.on || ok != c.ok {
			t.Errorf("%s: %v %v", c.sw.Slug, on, ok)
		}
	}
	if _, ok := (active{}).state(cases[0].sw); ok {
		t.Error("unknown state must not count as inactive")
	}
}

// A feed that cannot be loaded is one error for every site, not one per
// site, and the other checks still run.
func TestFeedFailureReportedOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	env := &Env{StateDir: t.TempDir(), WordfenceKey: "k", WordfenceFeedURL: srv.URL}
	var sites []discovery.Site
	for _, n := range []string{"a", "b", "c"} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "wp-content", "uploads", "x.php"), "<?php system($_GET['c']);")
		sites = append(sites, discovery.Site{Name: n, WebRoot: dir, ContentDir: filepath.Join(dir, "wp-content")})
	}
	rep := Run(context.Background(), discovery.Result{Sites: sites}, []Check{UploadsPHP{}, NewVulnerabilities(env)})
	if len(rep.Errors) != 1 || rep.Errors[0].Site != "" || rep.Errors[0].Check != "vulnerabilities" {
		t.Errorf("errors: %+v", rep.Errors)
	}
	if len(rep.Findings) != 3 {
		t.Errorf("the other checks must run on every site: %d findings", len(rep.Findings))
	}
}

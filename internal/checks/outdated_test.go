package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
)

// fakeWPOrgAPI answers like api.wordpress.org, 404 with a reason for
// closed plugins included.
func fakeWPOrgAPI(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slug := r.URL.Query().Get("request[slug]")
		switch {
		case r.URL.Path == "/core/stable-check/1.0/":
			json.NewEncoder(w).Encode(map[string]string{"6.4.2": "insecure", "6.4.14": "outdated", "6.8.3": "outdated", "7.1.4": "latest"})
		case slug == "fresh":
			json.NewEncoder(w).Encode(map[string]any{"version": "2.0", "last_updated": "2026-11-01 5:46am GMT"})
		case slug == "old":
			json.NewEncoder(w).Encode(map[string]any{"version": "1.0", "last_updated": "2021-03-02 1:00pm GMT"})
		case slug == "gone":
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]any{"error": "closed", "closed": true, "closed_date": "2021-01-30", "reason": "security-issue", "reason_text": "Security Issue"})
		default:
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]any{"error": "Plugin not found."})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOutdated(t *testing.T) {
	srv := fakeWPOrgAPI(t)
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	plugin := func(slug, version string) {
		write(t, filepath.Join(content, "plugins", slug, slug+".php"), "<?php\n/*\nPlugin Name: "+slug+"\nVersion: "+version+"\n*/")
	}
	plugin("fresh", "1.5")   // update available
	plugin("old", "1.0")     // abandoned
	plugin("gone", "3.0")    // closed for a security issue
	plugin("premium", "9.9") // not on wordpress.org
	pools := t.TempDir()
	write(t, filepath.Join(pools, "etc", "php81rc", "fpm.d", "shop.conf"), "[shop]\nuser = shop\n")
	write(t, filepath.Join(pools, "etc", "php", "8.2", "fpm", "pool.d", "www.conf"), "[www]\nuser = www-data\nchdir = "+root+"\n")

	env := &Env{HTTP: srv.Client(), WordPressAPI: srv.URL, StateDir: t.TempDir()}
	c := NewOutdated(env)
	c.poolRoot = pools
	c.now = func() time.Time { return time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC) }
	site := discovery.Site{Name: "shop", WebRoot: root, CoreDir: root, ContentDir: content, Version: "6.4.2"}
	fs, err := c.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	got := messagesOf(fs)
	for _, want := range []string{
		`high plugin "gone" (gone) was closed on wordpress.org on 2021-01-30 (reason: Security Issue)`,
		`low plugin "old" (old) has not been updated by its author since 2021-03-02`,
		`high WordPress 6.4.2 has security fixes that are not installed: update to 6.4.14`,
		`medium PHP 8.1, which runs this site, has not received security fixes since 2025-12-31`,
		`info 1 plugin and theme update(s) available: fresh 1.5 → 2.0`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if len(fs) != 5 || strings.Contains(got, "premium") {
		t.Errorf("findings:\n%s", got)
	}

	// Another site, served by PHP 8.2 (by its path): its end is near.
	site.Name, site.Version = "other", "7.1.4"
	fs, _ = c.Run(context.Background(), site)
	identified(t, fs)
	if got := messagesOf(fs); !strings.Contains(got, "low PHP 8.2, which runs this site, stops receiving security fixes on 2026-12-31") || strings.Contains(got, "WordPress") {
		t.Errorf("other site:\n%s", got)
	}
}

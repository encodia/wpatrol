package checks

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func gzipped(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func TestClassify(t *testing.T) {
	cases := map[string]fileKind{
		"backup.sql": kindDump, "db.sql.gz": kindDump, "site.mysql": kindDump, "x.sql.zip": kindDump,
		"site.zip": kindArchive, "www.tar.gz": kindArchive, "a.tgz": kindArchive, "x.wpress": kindArchive, "x.7z": kindArchive,
		"wp-config.php.bak": kindConfigCopy, "wp-config.old": kindConfigCopy, ".wp-config.php.swp": kindConfigCopy, "wp-config.txt": kindConfigCopy,
		".env": kindEnv, ".env.production": kindEnv,
		// Not sensitive.
		"wp-config.php": kindNone, "wp-config-sample.php": kindNone, "wp-config-old.php": kindNone,
		".env.example": kindNone, "style.css.gz": kindNone, "sitemap.xml.gz": kindNone, "app.js.br": kindNone,
		"photo.jpg": kindNone, "mysql.php": kindNone,
	}
	for name, want := range cases {
		if got, _ := classify(name); got != want {
			t.Errorf("%s: kind %d, want %d", name, got, want)
		}
	}
}

func TestSensitiveFilesClassic(t *testing.T) {
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	installRelease(t, root)
	p := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	// Reported.
	write(t, p("wp-config.php.bak"), "<?php define( 'DB_PASSWORD', 's3cret' );")
	write(t, p("wp-config.txt"), "notes")
	write(t, p("dump.sql"), "-- MySQL dump 10.13")
	write(t, p("backup-2026-11-01.tar.gz"), "\x1f\x8b archive")
	write(t, p(".env"), "DB_PASSWORD=secret\n")
	// The .env of a library's tests, as shipped by Redis Object Cache.
	write(t, p("wp-content/plugins/redis-cache/dependencies/colinmollenhour/credis/testenv/.env"), "REDIS_PASSWORD=password-for-testing\n")
	// Not a test directory of a plugin: still critical.
	write(t, p("wp-content/tests/.env"), "DB_PASSWORD=secret\n")
	write(t, p("wp-content/uploads/2026/11/site-backup.zip"), "PK zip")
	write(t, p("wp-content/uploads/export.wpress"), "data")
	write(t, p("wp-content/uploads/2026/11/wordpress.zip"), "PK") // the zipped site
	write(t, p("wp-content/updraft/backup_2026-11-01-0500_Site_abc-db.gz"), "\x1f\x8b")
	write(t, p("wp-content/updraft/backup_2026-11-01-0500_Site_abc-plugins.zip"), "PK")
	write(t, p("wp-content/uploads/backwpup-1a2b-backups/2026-11-01.zip"), "PK")
	write(t, p("wp-content/plugins/tool/data/export.sql.gz"), gzipped(t, "-- phpMyAdmin SQL Dump\nCREATE TABLE `wp_options`"))

	// Not reported.
	write(t, p("wp-content/uploads/2026/11/press-kit.zip"), "PK") // meant to be downloaded
	// Packages and products distributed by plugins, even with names that
	// look like backups.
	write(t, p("wp-content/uploads/satispress-00yb3M8ezYdR/packages/wordpress-feed-for-facebook/wordpress-feed-for-facebook-1.0.2.zip"), "PK")
	write(t, p("wp-content/uploads/satispress-00yb3M8ezYdR/packages/db-tools/db-tools-2.0.zip"), "PK")
	write(t, p("wp-content/uploads/woocommerce_uploads/2026/11/ebook.zip"), "PK")
	write(t, p("wp-content/uploads/edd/2026/11/backup-pro.zip"), "PK")
	write(t, p("wp-content/uploads/2026/11/wordpress-seo-guide.zip"), "PK") // "wordpress" in a longer name
	write(t, p("wp-content/plugins/tool/install.sql"), "CREATE TABLE {prefix}tool_items (id int);")
	write(t, p("wp-content/themes/theme/demo/content.zip"), "PK")
	write(t, p("wp-content/plugins/tool/vendor/pkg/tests/fixture.sql"), "-- MySQL dump")
	write(t, p("wp-content/cache/page.html.gz"), "\x1f\x8b")
	write(t, p("wp-content/upgrade/plugin.zip"), "PK")
	write(t, p("sitemap.xml.gz"), "\x1f\x8b")
	write(t, p("empty.sql"), "")
	write(t, p(".env.example"), "DB_PASSWORD=")
	write(t, p("wp-includes/oops.zip"), "PK") // core-integrity's business
	// A second WordPress in a subdirectory is checked as its own site.
	write(t, p("old/wp-settings.php"), "<?php")
	write(t, p("old/old-backup.zip"), "PK")

	site := discovery.Site{ProjectRoot: root, WebRoot: root, CoreDir: root, ContentDir: content}
	fs, err := SensitiveFiles{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]findings.Severity{
		p("wp-config.php.bak"):        findings.Critical,
		p("wp-config.txt"):            findings.High,
		p("dump.sql"):                 findings.High,
		p("backup-2026-11-01.tar.gz"): findings.Medium,
		p(".env"):                     findings.Critical,
		p("wp-content/plugins/redis-cache/dependencies/colinmollenhour/credis/testenv/.env"): findings.Low,
		p("wp-content/tests/.env"):                      findings.Critical,
		p("wp-content/uploads/2026/11/site-backup.zip"): findings.Medium,
		p("wp-content/uploads/export.wpress"):           findings.Medium,
		p("wp-content/uploads/2026/11/wordpress.zip"):   findings.Medium,
		p("wp-content/updraft"):                         findings.Low,
		p("wp-content/uploads/backwpup-1a2b-backups"):   findings.Low,
		p("wp-content/plugins/tool/data/export.sql.gz"): findings.High,
	}
	for _, f := range fs {
		sev, ok := want[f.Path]
		if !ok || sev != f.Severity {
			t.Errorf("unexpected: %s %s (%s)", f.Severity, f.Path, f.Message)
		}
		delete(want, f.Path)
		if f.Path == p("wp-content/updraft") && !strings.Contains(f.Message, "2 backups made by UpdraftPlus") {
			t.Errorf("updraft message: %s", f.Message)
		}
	}
	for path, sev := range want {
		t.Errorf("missing: %s %s", sev, path)
	}
}

func TestSensitiveFilesComposerAndDeployer(t *testing.T) {
	// Bedrock: dumps outside the web root are reported as low.
	proj := t.TempDir()
	web := filepath.Join(proj, "web")
	write(t, filepath.Join(web, "wp", "wp-settings.php"), "<?php")
	write(t, filepath.Join(web, "app", "plugins", "x", "x.php"), "<?php")
	write(t, filepath.Join(web, "db.sql"), "x")
	write(t, filepath.Join(proj, "dumps", "prod.sql.gz"), "x")
	write(t, filepath.Join(proj, ".env"), "DB_PASSWORD=secret") // where Bedrock wants it
	write(t, filepath.Join(proj, "vendor", "a", "b.zip"), "PK")
	site := discovery.Site{ProjectRoot: proj, WebRoot: web, CoreDir: filepath.Join(web, "wp"), ContentDir: filepath.Join(web, "app"), Layout: discovery.LayoutBedrock}
	fs, err := SensitiveFiles{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || fs[0].Path != filepath.Join(proj, "dumps", "prod.sql.gz") || fs[0].Severity != findings.Low ||
		fs[1].Path != filepath.Join(web, "db.sql") || fs[1].Severity != findings.High {
		t.Errorf("bedrock:\n%s", messages(fs))
	}

	// Deployer: uploads is a link to shared/.
	app := t.TempDir()
	shared := filepath.Join(app, "shared", "wp-content", "uploads")
	write(t, filepath.Join(shared, "db-backup.sql"), "x")
	rel := filepath.Join(app, "releases", "17")
	write(t, filepath.Join(rel, "wp-content", "plugins", "x.php"), "<?php")
	if err := os.Symlink(shared, filepath.Join(rel, "wp-content", "uploads")); err != nil {
		t.Fatal(err)
	}
	site = discovery.Site{ProjectRoot: rel, WebRoot: rel, CoreDir: rel, ContentDir: filepath.Join(rel, "wp-content")}
	fs, err = SensitiveFiles{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != filepath.Join(shared, "db-backup.sql") {
		t.Errorf("deployer:\n%s", messages(fs))
	}
}

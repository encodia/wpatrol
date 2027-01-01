package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// touch creates a file (and its parent directories) with the given content.
func touch(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeCore creates the minimum files that make dir look like a WordPress core.
func fakeCore(t *testing.T, dir, version string) {
	t.Helper()
	touch(t, filepath.Join(dir, "wp-includes", "version.php"),
		"<?php\n$wp_version = '"+version+"';\n$wp_db_version = 58975;\n")
	touch(t, filepath.Join(dir, "wp-settings.php"), "<?php\n")
	mkdir(t, filepath.Join(dir, "wp-admin"))
}

func fakeContent(t *testing.T, dir string) {
	t.Helper()
	mkdir(t, filepath.Join(dir, "plugins"))
	mkdir(t, filepath.Join(dir, "themes"))
	mkdir(t, filepath.Join(dir, "uploads"))
}

func fakeClassic(t *testing.T, dir, version string) {
	t.Helper()
	fakeCore(t, dir, version)
	fakeContent(t, filepath.Join(dir, "wp-content"))
	touch(t, filepath.Join(dir, "wp-config.php"), "<?php\n")
}

func findOne(t *testing.T, root string) Site {
	t.Helper()
	res, err := Find(Options{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sites) != 1 {
		t.Fatalf("expected 1 site, got %d: %+v", len(res.Sites), res.Sites)
	}
	return res.Sites[0]
}

func TestClassic(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "example.com")
	fakeClassic(t, site, "6.8.3")

	s := findOne(t, root)
	if s.Layout != LayoutClassic || s.Version != "6.8.3" || s.WebRoot != site || s.CoreDir != site {
		t.Errorf("unexpected site: %+v", s)
	}
	if s.ContentDir != filepath.Join(site, "wp-content") {
		t.Errorf("content dir = %q", s.ContentDir)
	}
	if len(s.ConfigFiles) != 1 || s.ConfigFiles[0] != filepath.Join(site, "wp-config.php") {
		t.Errorf("config files = %v", s.ConfigFiles)
	}
	if len(s.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", s.Warnings)
	}
}

func TestClassicConfigOneLevelUp(t *testing.T) {
	root := t.TempDir()
	docroot := filepath.Join(root, "acme", "public_html")
	fakeCore(t, docroot, "6.8.3")
	fakeContent(t, filepath.Join(docroot, "wp-content"))
	touch(t, filepath.Join(root, "acme", "wp-config.php"), "<?php\n")

	s := findOne(t, root)
	if len(s.ConfigFiles) != 1 || s.ConfigFiles[0] != filepath.Join(root, "acme", "wp-config.php") {
		t.Errorf("config files = %v", s.ConfigFiles)
	}
	if s.Name != "acme" {
		t.Errorf("name = %q, want the parent of public_html", s.Name)
	}
}

func TestLocale(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "it")
	fakeClassic(t, site, "6.8.3")
	touch(t, filepath.Join(site, "wp-includes", "version.php"),
		"<?php\n$wp_version = '6.8.3';\n$wp_local_package = 'it_IT';\n")

	if s := findOne(t, root); s.Locale != "it_IT" {
		t.Errorf("locale = %q", s.Locale)
	}
}

func TestBedrock(t *testing.T) {
	root := t.TempDir()
	proj := filepath.Join(root, "shop")
	touch(t, filepath.Join(proj, "composer.json"), `{"require":{"roots/wordpress":"^6.8"}}`)
	touch(t, filepath.Join(proj, "config", "application.php"), "<?php\n")
	touch(t, filepath.Join(proj, ".env"), "DB_NAME=shop\n")
	touch(t, filepath.Join(proj, "web", "wp-config.php"), "<?php\n")
	fakeContent(t, filepath.Join(proj, "web", "app"))
	fakeCore(t, filepath.Join(proj, "web", "wp"), "6.8.2")

	s := findOne(t, root)
	if s.Layout != LayoutBedrock {
		t.Errorf("layout = %q", s.Layout)
	}
	if s.ProjectRoot != proj || s.WebRoot != filepath.Join(proj, "web") || s.ContentDir != filepath.Join(proj, "web", "app") {
		t.Errorf("unexpected paths: %+v", s)
	}
	if s.Name != "shop" || s.Version != "6.8.2" {
		t.Errorf("unexpected site: %+v", s)
	}
	if len(s.ConfigFiles) != 2 {
		t.Errorf("config files = %v", s.ConfigFiles)
	}
}

func TestRadicle(t *testing.T) {
	root := t.TempDir()
	proj := filepath.Join(root, "radicle-site")
	touch(t, filepath.Join(proj, "composer.json"), `{"require":{"roots/acorn":"^5.0","roots/wordpress":"^6.8"}}`)
	touch(t, filepath.Join(proj, "config", "theme.php"), "<?php\n")
	touch(t, filepath.Join(proj, ".env"), "DB_NAME=radicle\n")
	touch(t, filepath.Join(proj, "public", "wp-config.php"), "<?php\n")
	fakeContent(t, filepath.Join(proj, "public", "content"))
	fakeCore(t, filepath.Join(proj, "public", "wp"), "6.8.3")

	s := findOne(t, root)
	if s.Layout != LayoutRadicle {
		t.Errorf("layout = %q", s.Layout)
	}
	if s.ContentDir != filepath.Join(proj, "public", "content") || s.ProjectRoot != proj {
		t.Errorf("unexpected paths: %+v", s)
	}
}

func TestRunCloud(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "home", "alice", "webapps", "blog")
	fakeClassic(t, site, "6.8.3")

	s := findOne(t, root)
	if s.Platform != "runcloud" || s.Name != "blog" {
		t.Errorf("unexpected site: %+v", s)
	}
}

func TestNestedInstallation(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "example.com")
	fakeClassic(t, main, "6.8.3")
	fakeClassic(t, filepath.Join(main, "blog"), "6.4.1")

	res, err := Find(Options{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sites) != 2 {
		t.Fatalf("expected 2 sites, got %d", len(res.Sites))
	}
}

func TestSkippedDirectories(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "example.com")
	fakeClassic(t, site, "6.8.3")
	// Fake cores in places that must never be reported or even walked.
	fakeCore(t, filepath.Join(site, "wp-content", "uploads", "backup"), "5.0.0")
	fakeCore(t, filepath.Join(root, "tool", "node_modules", "wp"), "5.0.0")
	fakeCore(t, filepath.Join(root, "excluded", "site"), "5.0.0")
	fakeCore(t, filepath.Join(root, "a", "b", "c", "d", "e", "f", "g", "h", "i"), "5.0.0")

	res, err := Find(Options{Roots: []string{root}, Exclude: []string{filepath.Join(root, "excluded")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sites) != 1 || res.Sites[0].WebRoot != site {
		t.Fatalf("expected only %s, got %+v", site, res.Sites)
	}
}

func TestMissingContentAndConfig(t *testing.T) {
	root := t.TempDir()
	fakeCore(t, filepath.Join(root, "bare"), "6.8.3")

	s := findOne(t, root)
	if len(s.Warnings) != 2 {
		t.Errorf("expected 2 warnings, got %v", s.Warnings)
	}
}

func TestMissingRootIsReported(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	res, err := Find(Options{Roots: []string{missing}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != "does not exist" {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func TestDeploymentReleases(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "home", "acme", "webapps", "shop")
	fakeClassic(t, filepath.Join(app, "releases", "16"), "6.8.3")
	fakeClassic(t, filepath.Join(app, "releases", "17"), "6.8.3")
	if err := os.Symlink(filepath.Join(app, "releases", "17"), filepath.Join(app, "current")); err != nil {
		t.Fatal(err)
	}

	res, err := Find(Options{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sites) != 1 || res.Sites[0].WebRoot != filepath.Join(app, "releases", "17") || res.Sites[0].Name != "shop" {
		t.Fatalf("expected only the live release, got %+v", res.Sites)
	}
	if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "old deployment release (current is 17)") {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func TestReleasesWithoutCurrentAreAllScanned(t *testing.T) {
	root := t.TempDir()
	fakeClassic(t, filepath.Join(root, "app", "releases", "1"), "6.8.3")
	fakeClassic(t, filepath.Join(root, "app", "releases", "2"), "6.8.3")
	res, err := Find(Options{Roots: []string{root}})
	if err != nil || len(res.Sites) != 2 {
		t.Fatalf("sites %+v, err %v", res.Sites, err)
	}
}

// A Radicle site deployed with Deployer under a generic directory:
// <site>/htdocs/releases/<n>/public. It is named after the site, not after
// the release number.
func TestDeployedComposerSiteName(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "var", "www", "example-site", "htdocs")
	proj := filepath.Join(app, "releases", "161")
	touch(t, filepath.Join(proj, "composer.json"), `{"require":{"roots/acorn":"^5.0","roots/wordpress":"^6.8"}}`)
	touch(t, filepath.Join(proj, "config", "theme.php"), "<?php\n")
	touch(t, filepath.Join(proj, "public", "wp-config.php"), "<?php\n")
	fakeContent(t, filepath.Join(proj, "public", "content"))
	fakeCore(t, filepath.Join(proj, "public", "wp"), "6.8.3")
	if err := os.Symlink(proj, filepath.Join(app, "current")); err != nil {
		t.Fatal(err)
	}
	if s := findOne(t, root); s.Name != "example-site" || s.ProjectRoot != proj {
		t.Errorf("name = %q, project = %s", s.Name, s.ProjectRoot)
	}
}

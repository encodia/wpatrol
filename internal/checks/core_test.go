package checks

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// official is the "release" served by the fake checksum API.
var official = map[string]string{
	"index.php":                   "<?php require 'wp-blog-header.php';",
	"wp-settings.php":             "<?php // settings",
	"readme.html":                 "<html>readme</html>",
	"wp-admin/index.php":          "<?php // admin",
	"wp-includes/version.php":     "<?php $wp_version = '6.8.3';",
	"wp-includes/load.php":        "<?php // load",
	"wp-includes/js/jquery.js":    "/* jquery */",
	"wp-content/themes/index.php": "<?php // silence",
}

func md5Of(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fakeAPI serves checksums for 6.8.3 in en_US only.
func fakeAPI(t *testing.T) (*Env, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		if r.URL.Path != "/core/checksums/1.0/" || q.Get("version") != "6.8.3" || q.Get("locale") != "en_US" {
			w.Write([]byte(`{"checksums":false}`))
			return
		}
		sums := map[string]string{}
		for p, c := range official {
			sums[p] = md5Of(c)
		}
		json.NewEncoder(w).Encode(map[string]any{"checksums": sums})
	}))
	t.Cleanup(srv.Close)
	env := NewEnv()
	env.WordPressAPI = srv.URL
	return env, &calls
}

// installRelease writes the official files into dir, as a fresh install would.
func installRelease(t *testing.T, dir string) {
	t.Helper()
	for p, c := range official {
		write(t, filepath.Join(dir, filepath.FromSlash(p)), c)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func classicSite(dir string) discovery.Site {
	return discovery.Site{CoreDir: dir, WebRoot: dir, ContentDir: filepath.Join(dir, "wp-content"), Version: "6.8.3"}
}

func messages(fs []findings.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Severity.String() + " " + f.Path + " " + f.Message + "\n")
	}
	return b.String()
}

func TestCoreIntegrityClean(t *testing.T) {
	env, _ := fakeAPI(t)
	dir := t.TempDir()
	installRelease(t, dir)
	write(t, filepath.Join(dir, "wp-config.php"), "<?php // config")
	os.Remove(filepath.Join(dir, "readme.html")) // removing root files is common hardening

	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("expected no findings, got:\n%s", messages(fs))
	}
}

func TestCoreIntegrityCompromised(t *testing.T) {
	env, _ := fakeAPI(t)
	dir := t.TempDir()
	installRelease(t, dir)
	write(t, filepath.Join(dir, "wp-includes", "load.php"), "<?php eval($_POST['x']); // load")
	write(t, filepath.Join(dir, "wp-includes", "js", "jquery.js"), "/* jquery */ document.write('<script src=evil>')")
	write(t, filepath.Join(dir, "wp-includes", "css", "class-wp-cache.php"), "<?php // backdoor")
	write(t, filepath.Join(dir, "wp-admin", "notes.txt"), "hello")
	write(t, filepath.Join(dir, "wp-admin", "error_log"), "PHP Warning")
	write(t, filepath.Join(dir, "wp-xmlrpc-lite.php"), "<?php // dropper")
	os.Remove(filepath.Join(dir, "wp-admin", "index.php"))

	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]findings.Severity{
		filepath.Join(dir, "wp-includes", "load.php"):                  findings.Critical,
		filepath.Join(dir, "wp-includes", "js", "jquery.js"):           findings.High,
		filepath.Join(dir, "wp-includes", "css", "class-wp-cache.php"): findings.High,
		filepath.Join(dir, "wp-admin", "notes.txt"):                    findings.Low,
		filepath.Join(dir, "wp-xmlrpc-lite.php"):                       findings.Medium,
		filepath.Join(dir, "wp-admin", "index.php"):                    findings.Medium,
	}
	if len(fs) != len(want) {
		t.Fatalf("expected %d findings, got %d:\n%s", len(want), len(fs), messages(fs))
	}
	for _, f := range fs {
		if sev, ok := want[f.Path]; !ok || sev != f.Severity {
			t.Errorf("unexpected finding: %s %s (%s)", f.Severity, f.Path, f.Message)
		}
	}
}

func TestCoreRootIsStricterInDedicatedCoreDir(t *testing.T) {
	env, _ := fakeAPI(t)
	web := t.TempDir()
	core := filepath.Join(web, "wp")
	installRelease(t, core)
	write(t, filepath.Join(core, "shell.php"), "<?php")

	site := discovery.Site{CoreDir: core, WebRoot: web, Version: "6.8.3"}
	fs, err := NewCoreIntegrity(env).Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != findings.High {
		t.Errorf("expected one high finding, got:\n%s", messages(fs))
	}
}

func TestCoreLocaleFallbackAndCache(t *testing.T) {
	env, calls := fakeAPI(t)
	check := NewCoreIntegrity(env)
	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		installRelease(t, dir)
		// A localized package changes version.php: it must not be reported
		// when falling back to the English checksums.
		write(t, filepath.Join(dir, "wp-includes", "version.php"), "<?php $wp_version = '6.8.3'; $wp_local_package = 'xx_XX';")
		site := classicSite(dir)
		site.Locale = "xx_XX"
		fs, err := check.Run(context.Background(), site)
		identified(t, fs)
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 0 {
			t.Errorf("expected no findings, got:\n%s", messages(fs))
		}
	}
	if *calls != 2 {
		t.Errorf("expected 2 API calls (xx_XX + en_US, then cached), got %d", *calls)
	}
}

func TestCoreUnknownVersion(t *testing.T) {
	env, _ := fakeAPI(t)
	site := classicSite(t.TempDir())
	site.Version = "9.9.9"
	if _, err := NewCoreIntegrity(env).Run(context.Background(), site); err == nil {
		t.Error("expected an error for a version without checksums")
	}
	site.Version = ""
	if _, err := NewCoreIntegrity(env).Run(context.Background(), site); err == nil {
		t.Error("expected an error for an unknown version")
	}
}

func TestCoreManyModifiedFilesAreSummarised(t *testing.T) {
	dir := t.TempDir()
	sums := map[string]string{}
	for i := 0; i < maxDetailed+10; i++ {
		p := "wp-includes/f" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".php"
		sums[p] = md5Of("original")
		write(t, filepath.Join(dir, filepath.FromSlash(p)), "modified")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"checksums": sums})
	}))
	defer srv.Close()
	env := NewEnv()
	env.WordPressAPI = srv.URL

	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != maxDetailed+1 || !strings.Contains(fs[maxDetailed].Message, "10 more") {
		t.Errorf("expected %d findings with a summary, got %d:\n%s", maxDetailed+1, len(fs), messages(fs))
	}
}

func TestCoreConfigFiles(t *testing.T) {
	env, _ := fakeAPI(t)
	dir := t.TempDir()
	installRelease(t, dir)
	write(t, filepath.Join(dir, "wp-admin", ".htaccess"), "AuthType Basic\n")
	write(t, filepath.Join(dir, "wp-includes", ".user.ini"), "auto_prepend_file=/tmp/x\n")

	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]findings.Severity{
		filepath.Join(dir, "wp-admin", ".htaccess"):    findings.Info,
		filepath.Join(dir, "wp-includes", ".user.ini"): findings.High,
	}
	if len(fs) != len(want) {
		t.Fatalf("expected %d findings, got:\n%s", len(want), messages(fs))
	}
	for _, f := range fs {
		if want[f.Path] != f.Severity {
			t.Errorf("unexpected finding: %s %s", f.Severity, f.Path)
		}
	}
}

// serveSums serves the given relative paths as the official release.
func serveSums(t *testing.T, files map[string]string) *Env {
	t.Helper()
	sums := map[string]string{}
	for p, c := range files {
		sums[p] = md5Of(c)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"checksums": sums})
	}))
	t.Cleanup(srv.Close)
	env := NewEnv()
	env.WordPressAPI = srv.URL
	return env
}

func TestCoreTruncatedNames(t *testing.T) {
	long1 := "wp-includes/php-ai-client/src/Providers/ApiBasedImplementation/AbstractApiBasedModelMetadataDirectory.php"
	long2 := "wp-includes/php-ai-client/third-party/Http/Discovery/Strategy/CommonPsr17ClassesStrategy.php"
	// Two names that are cut to the same 100 characters: only one copy remains.
	long3 := "wp-includes/php-ai-client/src/Providers/Models/SpeechGeneration/Contracts/SpeechGenerationModelInterface.php"
	long4 := "wp-includes/php-ai-client/src/Providers/Models/SpeechGeneration/Contracts/SpeechGenerationOperationModelInterface.php"
	release := map[string]string{long1: "<?php // a", long2: "<?php // b", long3: "<?php // c", long4: "<?php // d", "wp-includes/load.php": "<?php // load", "wp-includes/gone.php": "<?php // gone"}
	env := serveSums(t, release)
	cut := func(rel string) string { return ("wordpress/" + rel)[len("wordpress/"):100] }

	// Site A: only truncated copies exist (wp core download with PharData).
	dir := t.TempDir()
	for _, l := range []string{long1, long2, long3, long4} {
		write(t, filepath.Join(dir, filepath.FromSlash(cut(l))), "<?php")
	}
	write(t, filepath.Join(dir, "wp-includes", "load.php"), "<?php // load")
	write(t, filepath.Join(dir, "wp-includes", "load.php.orig"), "<?php // old load")
	site := classicSite(dir)
	site.Version = "7.1.4"
	fs, err := NewCoreIntegrity(env).Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	// One grouped finding for the 4 cut files, gone.php on its own, the backup.
	if len(fs) != 3 {
		t.Fatalf("expected 3 findings, got:\n%s", messages(fs))
	}
	g := fs[0]
	if g.Severity != findings.Medium || !strings.Contains(g.Message, "4 core files are missing: their names were cut") ||
		!strings.Contains(g.Message, "wp core update --force --version=7.1.4") || g.Path != filepath.Join(dir, "wp-includes", "php-ai-client") {
		t.Errorf("unexpected grouped finding: %s %s (%s)", g.Severity, g.Path, g.Message)
	}
	if fs[1].Path != filepath.Join(dir, "wp-includes", "gone.php") || fs[1].Message != "core file is missing" {
		t.Errorf("unexpected finding: %+v", fs[1])
	}

	// Site B: real files and truncated leftovers.
	dir = t.TempDir()
	for _, l := range []string{long1, long2, long3, long4} {
		write(t, filepath.Join(dir, filepath.FromSlash(l)), release[l])
		write(t, filepath.Join(dir, filepath.FromSlash(cut(l))), "<?php")
	}
	write(t, filepath.Join(dir, "wp-includes", "load.php"), "<?php // load")
	write(t, filepath.Join(dir, "wp-includes", "gone.php"), "<?php // gone")
	fs, err = NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != findings.Low || !strings.Contains(fs[0].Message, "truncated copies of core files") {
		t.Errorf("expected one grouped low finding:\n%s", messages(fs))
	}
}

func TestCoreWordfenceLoader(t *testing.T) {
	env, _ := fakeAPI(t)
	dir := t.TempDir()
	installRelease(t, dir)
	write(t, filepath.Join(dir, "wordfence-waf.php"), `<?php
// Before removing this file, please verify the PHP ini setting `+"`auto_prepend_file`"+` does not point to this.

if (file_exists(__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php')) {
	define("WFWAF_LOG_PATH", __DIR__.'/wp-content/wflogs/');
	include_once __DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php';
}
`)
	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("the Wordfence loader should not be reported:\n%s", messages(fs))
	}

	// Same name, malicious content.
	write(t, filepath.Join(dir, "wordfence-waf.php"), "<?php // wordfence/waf/bootstrap.php\neval($_POST['x']);")
	fs, _ = NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if len(fs) != 1 {
		t.Errorf("a fake wordfence-waf.php must be reported:\n%s", messages(fs))
	}
}

func TestCoreGroupedExtras(t *testing.T) {
	env, _ := fakeAPI(t)

	// .listing files left by a wget FTP mirror: one grouped low finding.
	dir := t.TempDir()
	installRelease(t, dir)
	for _, d := range []string{"wp-admin", "wp-admin/css", "wp-includes", "wp-includes/js"} {
		write(t, filepath.Join(dir, filepath.FromSlash(d), ".listing"), "drwxr-xr-x ...")
	}
	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != findings.Low || !strings.Contains(fs[0].Message, "4 .listing files") {
		t.Errorf("unexpected findings:\n%s", messages(fs))
	}

	// .htaccess in many core subdirectories: one high finding.
	dir = t.TempDir()
	installRelease(t, dir)
	for _, d := range []string{"wp-admin", "wp-admin/css", "wp-admin/js", "wp-includes", "wp-includes/js", "wp-includes/css"} {
		write(t, filepath.Join(dir, filepath.FromSlash(d), ".htaccess"), "<FilesMatch \".*\">Deny from all</FilesMatch>")
	}
	fs, _ = NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if len(fs) != 1 || fs[0].Severity != findings.High || !strings.Contains(fs[0].Message, "6 core directories") {
		t.Errorf("unexpected findings:\n%s", messages(fs))
	}
}

func TestCoreSampleConfigAndDeployTools(t *testing.T) {
	release := map[string]string{"wp-config-sample.php": "<?php // sample", "wp-includes/load.php": "<?php // load"}
	env := serveSums(t, release)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "wp-includes", "load.php"), "<?php // load")
	write(t, filepath.Join(dir, "wp-config-sample.php"), "<?php // sample, edited by hand\ndefine('DB_NAME', 'x');")
	write(t, filepath.Join(dir, "deploy.php"), "<?php\nnamespace Deployer;\nrequire 'recipe/common.php';\nhost('example.com');\n")
	write(t, filepath.Join(dir, "cachetool.phar"), "#!/usr/bin/env php\n<?php Phar::mapPhar(); __HALT_COMPILER();")

	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("expected 3 findings, got:\n%s", messages(fs))
	}
	for _, f := range fs {
		if f.Severity != findings.Low {
			t.Errorf("expected low: %s %s (%s)", f.Severity, f.Path, f.Message)
		}
	}

	// A sample config with injected code is critical.
	write(t, filepath.Join(dir, "wp-config-sample.php"), "<?php @eval($_POST['x']);")
	fs, _ = NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if fs[0].Severity != findings.Critical {
		t.Errorf("expected critical first:\n%s", messages(fs))
	}
}

func TestDeployerRecipeVariants(t *testing.T) {
	dir := t.TempDir()
	variants := []string{
		// The recipe found on a server (start of the file).
		`<?php

namespace Deployer;

/**
 * Run the script only locally (PHP_SELF contains the path of 'dep' binary)
 */
if (!isset($_SERVER['PHP_SELF']) || 'dep' != substr($_SERVER['PHP_SELF'], -3)) {
    header("HTTP/1.0 404 Not Found");
    exit;
}

require 'recipe/wordpress.php';
require 'recipe/cachetool.php';
require 'recipe/npm.php';

task('deploy:assets', function () { run('cd {{release_path}} && npm ci && npm run build'); });
`,
		"<?php\nnamespace Deployer;\nrequire 'recipe/common.php';",
		"<?php\nrequire 'recipe/laravel.php';\nset('application', 'shop');",
		"<?php\nuse function Deployer\\{host, task, run};\nhost('example.com');",
		"<?php\n\\Deployer\\set('repository', 'git@github.com:acme/shop.git');",
	}
	for i, v := range variants {
		p := filepath.Join(dir, fmt.Sprint(i), "deploy.php")
		write(t, p, v)
		if tool, err := deploymentTool(p); err != nil || tool == "" {
			t.Errorf("variant %d not recognised: %q", i, v)
		}
	}
	p := filepath.Join(dir, "x", "deploy.php")
	write(t, p, "<?php // deploy\neval($_POST['c']);")
	if tool, _ := deploymentTool(p); tool != "" {
		t.Error("a deploy.php without Deployer must not be recognised")
	}
	write(t, p, "<?php\nnamespace Deployer;\neval(base64_decode('...'));")
	if tool, _ := deploymentTool(p); tool != "" {
		t.Error("a recipe with obfuscated code must not be recognised")
	}
}

func TestKnownMalwareNamesAndMissingText(t *testing.T) {
	release := map[string]string{
		"wp-includes/load.php":               "<?php // load",
		"wp-includes/ID3/license.txt":        "license",
		"wp-includes/js/tinymce/license.txt": "license",
	}
	env := serveSums(t, release)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "wp-includes", "load.php"), "<?php // load")
	write(t, filepath.Join(dir, "wp-includes", "wp-tmp.php"), "<?php // payload")
	write(t, filepath.Join(dir, "wp-includes", "wp-feed.php"), "<?php // payload")
	// The license.txt files are missing: not reported.
	fs, err := NewCoreIntegrity(env).Run(context.Background(), classicSite(dir))
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("expected 2 findings, got:\n%s", messages(fs))
	}
	for _, f := range fs {
		if f.Severity != findings.Critical || !strings.Contains(f.Message, "WP-VCD") {
			t.Errorf("unexpected finding: %s %s (%s)", f.Severity, f.Path, f.Message)
		}
	}
}

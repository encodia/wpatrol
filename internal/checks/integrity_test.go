package checks

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

const (
	shopMain = "<?php\n/*\nPlugin Name: Shop\nVersion: 2.0\n*/\nrequire __DIR__ . '/inc/core.php';"
	shopCore = "<?php function shop() {}"
	shopJS   = "console.log('shop');"
	themeCSS = "/*\nTheme Name: Blank\nVersion: 1.0\n*/"
	themeFn  = "<?php add_action('init', 'blank');"
)

// fakeWPOrg serves the checksums of shop 2.0 (with two hashes for one file,
// as wordpress.org does when trunk and tag differ) and the package of the
// theme blank 1.0; everything else is 404.
func fakeWPOrg(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/plugin-checksums/shop/2.0.json":
			json.NewEncoder(w).Encode(map[string]any{"files": map[string]any{
				"shop.php":       map[string]any{"sha256": sha(shopMain)},
				"inc/core.php":   map[string]any{"sha256": []string{"0000", sha(shopCore)}},
				"js/shop.js":     map[string]any{"sha256": sha(shopJS)},
				"readme.txt":     map[string]any{"sha256": sha("readme")},
				"languages/x.mo": map[string]any{"sha256": sha("mo")},
			}})
		case "/theme/blank.1.0.zip":
			var b bytes.Buffer
			z := zip.NewWriter(&b)
			for name, content := range map[string]string{"blank/style.css": themeCSS, "blank/functions.php": themeFn} {
				f, _ := z.Create(name)
				f.Write([]byte(content))
			}
			z.Close()
			w.Write(b.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func integritySite(t *testing.T, root string) discovery.Site {
	content := filepath.Join(root, "wp-content")
	write(t, filepath.Join(content, "plugins", "shop", "shop.php"), shopMain)
	write(t, filepath.Join(content, "plugins", "shop", "inc", "core.php"), shopCore)
	write(t, filepath.Join(content, "plugins", "shop", "js", "shop.js"), shopJS)
	write(t, filepath.Join(content, "plugins", "shop", "cache", "data.json"), "{}") // written by the plugin: ignored
	write(t, filepath.Join(content, "themes", "blank", "style.css"), themeCSS)
	write(t, filepath.Join(content, "themes", "blank", "functions.php"), themeFn)
	write(t, filepath.Join(content, "plugins", "custom", "custom.php"), "<?php\n/*\nPlugin Name: Custom\nVersion: 1.0\n*/")
	write(t, filepath.Join(content, "mu-plugins", "loader.php"), "<?php // loader")
	return discovery.Site{Name: "shop", WebRoot: root, ContentDir: content}
}

func messagesOf(fs []findings.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Severity.String() + " " + f.Message + " " + filepath.Base(f.Path) + "\n")
	}
	return b.String()
}

func TestPluginIntegrity(t *testing.T) {
	srv, calls := fakeWPOrg(t)
	env := &Env{StateDir: t.TempDir(), WordPressDownloads: srv.URL}
	root := t.TempDir()
	site := integritySite(t, root)
	run := func() []findings.Finding {
		t.Helper()
		fs, err := NewPluginIntegrity(env).Run(context.Background(), site)
		identified(t, fs)
		if err != nil {
			t.Fatal(err)
		}
		return fs
	}

	// Clean: the official release, the theme package and first references.
	if fs := run(); len(fs) != 0 {
		t.Fatalf("clean site:\n%s", messagesOf(fs))
	}
	first := calls.Load()

	// Infection: official files modified and added; custom code changed.
	p := func(rel string) string { return filepath.Join(site.ContentDir, filepath.FromSlash(rel)) }
	write(t, p("plugins/shop/inc/core.php"), shopCore+"\n@eval($_POST['x']);")
	write(t, p("plugins/shop/js/shop.js"), shopJS+"document.write('<script src=//evil>');")
	write(t, p("plugins/shop/inc/wp-cache.php"), "<?php // dropped")
	write(t, p("themes/blank/functions.php"), themeFn+"\n// injected")
	write(t, p("plugins/custom/custom.php"), "<?php\n/*\nPlugin Name: Custom\nVersion: 1.0\n*/\n// changed")
	write(t, p("mu-plugins/new.php"), "<?php // new")
	fs := run()
	got := messagesOf(fs)
	for _, want := range []string{
		`critical plugin "Shop" 2.0: file differs from the official release on wordpress.org core.php`,
		`high plugin "Shop" 2.0: JavaScript file differs from the official release on wordpress.org shop.js`,
		`high plugin "Shop" 2.0: PHP file not in the official release on wordpress.org wp-cache.php`,
		`critical theme "Blank" 1.0: file differs from the official release on wordpress.org functions.php`,
		`high plugin "Custom" 1.0: file changed since`,
		`high mu-plugins: PHP file added since`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if len(fs) != 6 {
		t.Errorf("findings:\n%s", got)
	}
	if calls.Load() != first {
		t.Errorf("official hashes should come from the cache: %d more requests", calls.Load()-first)
	}

	// Approval records the custom code; official files stay reported.
	if n, err := NewPluginIntegrity(env).Approve(context.Background(), site); err != nil || n != 2 {
		t.Fatalf("approve: %d %v", n, err)
	}
	if fs := run(); len(fs) != 4 || strings.Contains(messagesOf(fs), "since") {
		t.Errorf("after approval:\n%s", messagesOf(fs))
	}
}

func TestPluginIntegrityReferences(t *testing.T) {
	srv, _ := fakeWPOrg(t)
	env := &Env{StateDir: t.TempDir(), WordPressDownloads: srv.URL}

	// A custom plugin named like a wordpress.org one, but a different
	// program: compared with its own reference, not reported as modified.
	root := t.TempDir()
	content := filepath.Join(root, "wp-content")
	write(t, filepath.Join(content, "plugins", "shop", "shop.php"), "<?php\n/*\nPlugin Name: Our Shop\nVersion: 2.0\n*/")
	write(t, filepath.Join(content, "plugins", "shop", "lib.php"), "<?php // ours")
	site := discovery.Site{Name: "x", WebRoot: root, ContentDir: content}
	if fs, err := NewPluginIntegrity(env).Run(context.Background(), site); err != nil || len(fs) != 0 {
		t.Errorf("unrelated plugin with a wordpress.org slug: %v\n%s", err, messagesOf(fs))
	}

	// Deployer: a new release is a legitimate change.
	app := t.TempDir()
	rel := func(n string) discovery.Site {
		dir := filepath.Join(app, "releases", n)
		c := filepath.Join(dir, "wp-content")
		write(t, filepath.Join(c, "plugins", "custom", "custom.php"), "<?php\n/*\nPlugin Name: Custom\nVersion: 1.0\n*/\n// release "+n)
		return discovery.Site{Name: "app", WebRoot: dir, ContentDir: c}
	}
	if fs, _ := NewPluginIntegrity(env).Run(context.Background(), rel("41")); len(fs) != 0 {
		t.Fatalf("release 41:\n%s", messagesOf(fs))
	}
	if fs, _ := NewPluginIntegrity(env).Run(context.Background(), rel("42")); len(fs) != 0 {
		t.Errorf("a deploy must renew the reference:\n%s", messagesOf(fs))
	}
	r42 := rel("42")
	write(t, filepath.Join(r42.ContentDir, "plugins", "custom", "custom.php"), "<?php\n/*\nPlugin Name: Custom\nVersion: 1.0\n*/\n// tampered")
	if fs, _ := NewPluginIntegrity(env).Run(context.Background(), r42); len(fs) != 1 {
		t.Errorf("a change inside a release:\n%s", messagesOf(fs))
	}

	// wordpress.org unreachable: reported, nothing invented.
	down := &Env{StateDir: t.TempDir(), WordPressDownloads: "http://127.0.0.1:1"}
	if _, err := NewPluginIntegrity(down).Run(context.Background(), integritySite(t, t.TempDir())); err == nil {
		t.Error("expected an error when wordpress.org is unreachable")
	}
	os.RemoveAll(down.StateDir)
}

// WordPress ships its own copy of Hello Dolly, different from the release
// of the hello-dolly plugin: the core checksums vouch for it.
func TestBundledPluginCopy(t *testing.T) {
	const bundled = "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/\n// as shipped with WordPress"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plugin-checksums/hello-dolly/1.7.2.json":
			json.NewEncoder(w).Encode(map[string]any{"files": map[string]any{"hello.php": map[string]any{"sha256": sha("the plugin release")}}})
		case "/core/checksums/1.0/":
			json.NewEncoder(w).Encode(map[string]any{"checksums": map[string]string{"wp-content/plugins/hello.php": md5Of(bundled)}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	env := &Env{HTTP: srv.Client(), WordPressAPI: srv.URL, WordPressDownloads: srv.URL, StateDir: t.TempDir()}
	for _, layout := range []string{"wp-content", "app"} { // classic, Bedrock
		root := t.TempDir()
		content := filepath.Join(root, layout)
		write(t, filepath.Join(content, "plugins", "hello.php"), bundled)
		site := discovery.Site{Name: "s", WebRoot: root, CoreDir: filepath.Join(root, "wp"), ContentDir: content, Version: "6.8.3"}
		if fs, err := NewPluginIntegrity(env).Run(context.Background(), site); err != nil || len(fs) != 0 {
			t.Errorf("%s: %v\n%s", layout, err, messagesOf(fs))
		}
		write(t, filepath.Join(content, "plugins", "hello.php"), bundled+"\n@eval($_POST[1]);")
		if fs, _ := NewPluginIntegrity(env).Run(context.Background(), site); len(fs) != 1 || fs[0].Severity != findings.Critical {
			t.Errorf("%s modified:\n%s", layout, messagesOf(fs))
		}
	}
}

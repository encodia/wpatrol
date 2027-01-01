package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
)

const salts = `define('AUTH_KEY', 'k1-unique'); define('SECURE_AUTH_KEY', 'k2'); define('LOGGED_IN_KEY', 'k3'); define('NONCE_KEY', 'k4');`

func classicHardening(t *testing.T, name, config string) discovery.Site {
	root := filepath.Join(t.TempDir(), name)
	write(t, filepath.Join(root, "wp-config.php"), "<?php\n"+config)
	os.MkdirAll(filepath.Join(root, "wp-content"), 0o755)
	return discovery.Site{Name: name, WebRoot: root, CoreDir: root, ProjectRoot: root, ContentDir: filepath.Join(root, "wp-content"),
		ConfigFiles: []string{filepath.Join(root, "wp-config.php")}}
}

func runHardening(t *testing.T, sites []discovery.Site, site discovery.Site) string {
	t.Helper()
	c := &Hardening{}
	c.UseSites(sites)
	fs, err := c.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	return messagesOf(fs)
}

func TestHardeningClassic(t *testing.T) {
	good := classicHardening(t, "good", salts+"\ndefine('WP_DEBUG', false); define('DISALLOW_FILE_EDIT', true);")
	if got := runHardening(t, []discovery.Site{good}, good); got != "" {
		t.Errorf("a hardened site:\n%s", got)
	}

	bad := classicHardening(t, "bad", `define('AUTH_KEY', 'put your unique phrase here'); define('NONCE_SALT', 'put your unique phrase here');
define('WP_DEBUG', true); define('WP_DEBUG_LOG', true);`)
	write(t, filepath.Join(bad.ContentDir, "debug.log"), "PHP Notice: Undefined index in /home/x/...")
	os.MkdirAll(filepath.Join(bad.WebRoot, ".git"), 0o755)
	write(t, filepath.Join(bad.WebRoot, ".user.ini"), "allow_url_include = On\nauto_prepend_file = '/home/x/wordfence-waf.php'\ndisplay_errors=0\n")
	got := runHardening(t, []discovery.Site{bad}, bad)
	for _, want := range []string{
		"medium WP_DEBUG is on and errors are shown to visitors",
		"low DISALLOW_FILE_EDIT is not set",
		"high secret keys left at their example value (AUTH_KEY, NONCE_SALT)",
		"medium debug log (",
		"medium .git directory in the web root",
		"high allow_url_include is on",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "auto_prepend_file") || strings.Contains(got, "display_errors") {
		t.Errorf("the Wordfence firewall loader and display_errors=0 are fine:\n%s", got)
	}

	// Two sites with the same keys (a copied configuration).
	a := classicHardening(t, "a", salts+"define('DISALLOW_FILE_EDIT', true);")
	b := classicHardening(t, "b", salts+"define('DISALLOW_FILE_EDIT', true);")
	if got := runHardening(t, []discovery.Site{a, b}, a); !strings.Contains(got, "medium same secret keys as b") {
		t.Errorf("shared keys:\n%s", got)
	}
}

func TestHardeningBedrockEnvironments(t *testing.T) {
	proj := t.TempDir()
	write(t, filepath.Join(proj, "config", "application.php"), `<?php
use Roots\WPConfig\Config;
use function Env\env;
Config::define('AUTH_KEY', env('AUTH_KEY'));
Config::define('DISALLOW_FILE_EDIT', true);
Config::define('WP_DEBUG_DISPLAY', false);
$env_config = __DIR__ . '/environments/' . WP_ENV . '.php';
if (file_exists($env_config)) { require_once $env_config; }
Config::apply();`)
	write(t, filepath.Join(proj, "config", "environments", "development.php"), `<?php
use Roots\WPConfig\Config;
Config::define('WP_DEBUG', true);
Config::define('WP_DEBUG_DISPLAY', true);`)
	site := discovery.Site{Name: "bed", ProjectRoot: proj, WebRoot: filepath.Join(proj, "web"), ContentDir: filepath.Join(proj, "web", "app"),
		Layout: discovery.LayoutBedrock, ConfigFiles: []string{filepath.Join(proj, ".env")}}

	write(t, filepath.Join(proj, ".env"), "DB_NAME=x\nWP_ENV=production\nAUTH_KEY='a real key'\n")
	if got := runHardening(t, []discovery.Site{site}, site); got != "" {
		t.Errorf("production:\n%s", got)
	}
	write(t, filepath.Join(proj, ".env"), "DB_NAME=x\nWP_ENV=development\nAUTH_KEY='generateme'\n")
	got := runHardening(t, []discovery.Site{site}, site)
	if !strings.Contains(got, "medium WP_DEBUG is on and errors are shown") || !strings.Contains(got, "high secret keys left at their example value (AUTH_KEY)") {
		t.Errorf("development with the example .env:\n%s", got)
	}
}

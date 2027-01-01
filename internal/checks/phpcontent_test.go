package checks

import (
	"archive/zip"
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// Samples modelled on files found on real sites.
const (
	twigWPML = `<?php

use WPML\Core\Twig\Environment;
use WPML\Core\Twig\Source;

/* settings.twig */
class __TwigTemplate_04f5e161ff5a94f72e91cf2575cf9a55b8684ed4665ee89b16dfe4e0ccb6674a extends \WPML\Core\Twig\Template
{
    public function __construct(Environment $env)
    {
        parent::__construct($env);
        $this->blocks = [];
    }

    protected function doDisplay(array $context, array $blocks = [])
    {
        echo "<div class=\"wpml-section\">";
        echo \WPML\Core\twig_escape_filter($this->env, $this->getAttribute(($context["strings"] ?? null), "title", []), "html", null, true);
    }
}
`
	charmap = `<?php
$icons = array();
$icons['Defaults'] =array( 'Defaults-glass' => array( "class" => '', "tags" => 'glass' ), 'Defaults-music' => array( "class" => '', "tags" => 'music' ) );
`
)

func TestBenignClassification(t *testing.T) {
	cases := []struct {
		name, path, content string
		benign              bool
	}{
		{"sucuri data", "uploads/sucuri/sucuri-settings.php", "<?php exit(0); ?>\n{\"sucuriscan_api_key\":false,\"x\":\"<?php system(1) ?>\"}\n", true},
		{"exit after a comment", "uploads/sucuri/sucuri-auditqueue.php", "<?php /* Sucuri Security - SiteCheck Malware Scanner */ exit(0); ?>\n{\"a\": \"it's data\"}", true},
		{"exit after line comments", "uploads/sucuri/sucuri-trustip.php", "<?php\n// Do not modify\n# data file\nexit(0);\n?>\n[]", true},
		{"sucuri datastore (real)", "uploads/sucuri/sucuri-auditqueue.php", "<?php\n// datastore=auditqueue;\n// created_on=1594191054;\n// updated_on=1594191054;\nexit(0);\n?>\n1594191054_4868:\"Debug: admin, 203.0.113.17; Sucuri plugin has been uninstalled\"\n", true},
		{"header payload", "uploads/m.php", "<?php $f = $_SERVER['HTTP_X_CMD'];", false},
		{"code hidden in the comment trick", "uploads/l.php", "<?php /* */ system('id'); exit; ?>", false},
		{"exit with message", "uploads/smush/smush-log.php", "<?php die('Access denied'); ?>\n[2026-11-08] resized", true},
		{"exit with interpolation", "uploads/i.php", "<?php die(\"{${system('id')}}\"); ?>", false},
		{"exit not first", "uploads/j.php", "<?php system('id'); exit; ?>", false},
		{"conditional exit first", "uploads/k.php", "<?php if (!defined('ABSPATH')) exit; system($_GET['c']);", false},
		{"silence", "uploads/index.php", "<?php\n// Silence is golden.\n", true},
		{"plain text, no tag (QuoteUp)", "uploads/QuoteUp_Files/index.php", "Sorry you don't have access", true},
		{"html, no tag", "uploads/f/index.php", "<html><body>Forbidden</body></html>\n", true},
		{"short tag", "uploads/g.php", "hello <? system($_GET['c']); ?>", false},
		{"short echo tag", "uploads/h.php", "<?=`id`?>", false},
		{"comment only", "uploads/a/index.php", "<?php /* nothing */ ?>", true},
		{"exit guard", "uploads/b/index.php", "<?php\n// Silence\nexit;\n", true},
		{"403 guard", "uploads/c/index.php", "<?php\nheader( 'HTTP/1.0 403 Forbidden' );\ndie();\n", true},
		{"wpforms 404 guard", "uploads/wpforms/cache/index.php", "<?php\nheader( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n", true},
		{"protocol header with code", "uploads/e/index.php", "<?php header($_SERVER['SERVER_PROTOCOL'].' 200 OK'); echo $_SERVER['HTTP_X'];", false},
		{"403 guard with message (real)", "uploads/backup/index.php", "<?php\n\nheader('HTTP/1.0 403 Forbidden');\ndie('<h1>Forbidden</h1>');\n", true},
		{"die message with interpolation", "uploads/n/index.php", "<?php die(\"{${system('id')}}\");", false},
		{"abspath guard", "uploads/d/index.php", "<?php defined( 'ABSPATH' ) || exit;", true},
		{"twig cache", "uploads/cache/wpml/twig/04/04f5.php", twigWPML, true},
		{"charmap", "uploads/smile_fonts/Defaults/charmap.php", charmap, true},

		{"web shell", "uploads/x.php", "<?php @eval($_POST['c']);", false},
		{"twig name, shell inside", "uploads/cache/twig/aa/bb.php", "<?php class __TwigTemplate_0123456789abcdef0123 extends Template {} system($_GET['c']);", false},
		{"twig class outside twig dir", "uploads/2026/x.php", twigWPML, false},
		{"function call", "uploads/y.php", "<?php $a = array(); unlink('/etc/x');", false},
		{"include", "uploads/z.php", "<?php include 'evil.txt';", false},
		{"interpolation", "uploads/w.php", "<?php $a = \"{${phpinfo()}}\";", false},
		{"variable function", "uploads/v.php", "<?php $f = 'sys'.'tem'; $f('id');", false},
		{"heredoc", "uploads/u.php", "<?php $a = <<<EOT\n${x}\nEOT;", false},
		{"method call", "uploads/t.php", "<?php $a->run();", false},
		{"code after // in a string", "uploads/r.php", "<?php $u = \"http://x\"; eval($_POST[1]);", false},
		{"code after an attribute", "uploads/q.php", "<?php #[A] eval($_POST[1]);", false},
		{"guard with // in a string", "uploads/p/index.php", "<?php header('40//3'); system('id');", false},
		{"backtick in a comment", "uploads/o/index.php", "<?php\n// Do not remove `this` file\nexit;\n", true},
		{"big guard", "uploads/s.php", "<?php http_response_code(403); " + string(bytes.Repeat([]byte("// x\n"), 600)), false},
	}
	dir := t.TempDir()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, filepath.FromSlash(c.path))
			write(t, p, c.content)
			got, err := benignPHP(p)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.benign {
				t.Errorf("benign = %v, want %v", got, c.benign)
			}
		})
	}
}

// storedZip builds a zip whose PHP file is stored uncompressed, so the PHP
// source appears in the first bytes of the archive (as in plugin packages).
func storedZip(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "plugin/plugin.php", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("<?php\n/* Plugin Name: Example */\n"))
	zw.Close()
	return buf.String()
}

func TestUploadsRealWorldFalsePositives(t *testing.T) {
	content := t.TempDir()
	up := filepath.Join(content, "uploads")
	write(t, filepath.Join(up, "satispress-x", "packages", "acf-pro", "acf-pro-6.8.11.zip"), storedZip(t))
	write(t, filepath.Join(up, "cache", "wpml", "twig", "04", "04f5e161ff5a94f7.php"), twigWPML)
	write(t, filepath.Join(up, "smile_fonts", "Defaults", "charmap.php"), charmap)
	write(t, filepath.Join(up, "wpforms", "cache", "index.php"), "<?php\nheader( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n")
	write(t, filepath.Join(up, ".htaccess"), "<Files *.php>\ndeny from all\n</Files>\n")

	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	fs, err := UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("expected no findings, got:\n%s", messages(fs))
	}
}

func TestUploadsConfigFiles(t *testing.T) {
	content := t.TempDir()
	up := filepath.Join(content, "uploads")
	write(t, filepath.Join(up, "2026", ".user.ini"), "auto_prepend_file=/tmp/x.jpg\n")
	write(t, filepath.Join(up, "2025", ".htaccess"), "AddHandler application/x-httpd-php .jpg\n")
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	fs, err := UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Errorf("expected 2 findings, got:\n%s", messages(fs))
	}
}

const wordfenceHtaccess = `# BEGIN Wordfence code execution protection
<IfModule mod_php5.c>
php_flag engine 0
</IfModule>
<IfModule mod_php7.c>
php_flag engine 0
</IfModule>
<IfModule mod_php.c>
php_flag engine 0
</IfModule>

AddHandler cgi-script .php .phtml .php3 .pl .py .jsp .asp .htm .shtml .sh .cgi
Options -ExecCGI
# END Wordfence code execution protection
`

func TestHtaccessEnablesPHP(t *testing.T) {
	cases := map[string]bool{
		wordfenceHtaccess:                                                           false,
		"<Files *.php>\ndeny from all\n</Files>\n":                                  false,
		"RemoveHandler .php\nAddType text/plain .php\n":                             false,
		"SetHandler none\n":                                                         false,
		"AddType application/x-httpd-php .jpg\n":                                    true,
		"AddHandler php7-script .png .ico\n":                                        true,
		"<FilesMatch \\.ico$>\nSetHandler application/x-httpd-php\n</FilesMatch>\n": true,
		"ForceType 'application/x-httpd-php'\n":                                     true,
	}
	for content, want := range cases {
		_, got := htaccessThreats([]byte(content))
		if got != want {
			t.Errorf("htaccessThreats(%q): enables PHP = %v, want %v", content, got, want)
		}
	}
}

func TestKnownUploadsFiles(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "uploads", "wpallimport", "functions.php"), "<?php\nfunction my_price($p) { return $p * 1.22; }\n")
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	fs, err := UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != findings.Info {
		t.Errorf("expected one info finding:\n%s", messages(fs))
	}
	write(t, filepath.Join(content, "uploads", "wpallimport", "functions.php"), "<?php eval(base64_decode('...'));")
	fs, _ = UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if len(fs) != 1 || fs[0].Severity != findings.High {
		t.Errorf("expected one high finding:\n%s", messages(fs))
	}
}

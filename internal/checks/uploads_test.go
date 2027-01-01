package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func TestUploadsClean(t *testing.T) {
	content := t.TempDir()
	up := filepath.Join(content, "uploads")
	write(t, filepath.Join(up, "2026", "11", "photo.jpg"), "\xff\xd8\xff\xe0 jpeg data")
	write(t, filepath.Join(up, "index.php"), "<?php\n// Silence is golden.\n")
	write(t, filepath.Join(up, "wc-logs", "index.php"), "<?php /* nothing here */ ?>")
	write(t, filepath.Join(up, "logs", "debug.log"), "<?php exit; ?>\n[2026-11-07] something happened")
	write(t, filepath.Join(up, "notes.txt"), "plain text mentioning php")
	// Compressed image data can contain "<?=" by chance; SVG and XMP use "<?xml".
	write(t, filepath.Join(up, "2026", "11", "chance.jpg"), "\xff\xd8\xff\xe0\x10\x8a<?=\x93\x01\xfe")
	write(t, filepath.Join(up, "2026", "11", "logo.svg"), "<?xml version=\"1.0\"?><svg></svg>")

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

func TestUploadsCompromised(t *testing.T) {
	content := t.TempDir()
	up := filepath.Join(content, "uploads")
	shell := filepath.Join(up, "2026", "10", "wp-update.php")
	phtml := filepath.Join(up, "cache.PHTML")
	ico := filepath.Join(up, "2025", "favicon_a1b2.ico")
	double := filepath.Join(up, "2026", "11", "image.php.jpg")
	polyglot := filepath.Join(up, "2026", "11", "avatar.gif")
	short := filepath.Join(up, "2026", "11", "x.png")
	write(t, shell, "<?php @eval(base64_decode($_POST['c']));")
	write(t, phtml, "<?php system($_GET['x']);")
	write(t, ico, "<?php $x = 'payload'; eval($x);")
	write(t, double, "\xff\xd8\xff\xe0 jpeg data")
	write(t, polyglot, "GIF89a\x01\x00<?php system($_GET['c']); ?>")
	write(t, short, "\n<?=`$_GET[c]`?>")

	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	fs, err := UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]findings.Severity{
		shell:    findings.High,
		phtml:    findings.High,
		ico:      findings.Critical,
		double:   findings.Medium,
		polyglot: findings.Critical,
		short:    findings.Critical,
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

func TestUploadsMissingDirectoryIsFine(t *testing.T) {
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: t.TempDir()}
	fs, err := UploadsPHP{}.Run(context.Background(), site)
	identified(t, fs)
	if err != nil || len(fs) != 0 {
		t.Errorf("expected nothing, got %v %v", fs, err)
	}
}

func TestUploadsUnknownContentDir(t *testing.T) {
	if _, err := (UploadsPHP{}).Run(context.Background(), discovery.Site{WebRoot: "/srv/site"}); err == nil {
		t.Error("expected an error when the content directory is unknown")
	}
}

func TestUploadsUnreadableFileIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	content := t.TempDir()
	p := filepath.Join(content, "uploads", "secret.jpg")
	write(t, p, "data")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	if _, err := (UploadsPHP{}).Run(context.Background(), site); err == nil {
		t.Error("expected an error for an unreadable file")
	}
}

// Deployer keeps uploads in shared/ and links it into each release.
func TestUploadsSymlinkedToShared(t *testing.T) {
	app := t.TempDir()
	shared := filepath.Join(app, "shared", "wp-content", "uploads")
	write(t, filepath.Join(shared, "2026", "11", "shell.php"), "<?php system($_GET['c']);")
	content := filepath.Join(app, "releases", "17", "wp-content")
	if err := os.MkdirAll(content, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, filepath.Join(content, "uploads")); err != nil {
		t.Fatal(err)
	}
	fs, err := UploadsPHP{}.Run(context.Background(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != filepath.Join(shared, "2026", "11", "shell.php") || fs[0].Severity < findings.High {
		t.Errorf("expected the PHP file in the shared uploads:\n%s", messages(fs))
	}
}

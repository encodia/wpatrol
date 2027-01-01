package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// rewriteKeepingTimes replaces the content of a file with one of the same
// size and sets its modification time back, as an attacker covering their
// tracks would: only the change time and the content differ.
func rewriteKeepingTimes(t *testing.T, path, content string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(content)) != info.Size() {
		t.Fatalf("content must keep the size of %s (%d bytes)", path, info.Size())
	}
	if err := os.WriteFile(path, []byte(content), info.Mode()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
}

func TestMD5CachedUsesTheCacheOnlyForUnchangedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "load.php")
	write(t, path, "<?php // load")
	cache := loadFileCache("", coreCacheVersion)
	info, _ := os.Stat(path)
	cache.put(path, fileKeyOf(info), "cached")
	if got, err := md5Cached(cache, path); err != nil || got != "cached" {
		t.Fatalf("unchanged file: got %q, %v; want the cached hash", got, err)
	}
	rewriteKeepingTimes(t, path, "<?php // LOAD")
	if got, _ := md5Cached(cache, path); got != md5Of("<?php // LOAD") {
		t.Errorf("changed file: got %q, want the hash of the new content", got)
	}
}

func TestCoreCacheSeesFilesChangedBetweenScans(t *testing.T) {
	env, _ := fakeAPI(t)
	env.StateDir = t.TempDir()
	dir := t.TempDir()
	installRelease(t, dir)
	site := classicSite(dir)

	if fs, err := NewCoreIntegrity(env).Run(context.Background(), site); err != nil || len(fs) != 0 {
		t.Fatalf("first scan: %v\n%s", err, messages(fs))
	}
	if entries, _ := os.ReadDir(filepath.Join(env.StateDir, "core-cache")); len(entries) != 1 {
		t.Fatalf("expected one cache file, got %d", len(entries))
	}
	load := filepath.Join(dir, "wp-includes", "load.php")
	rewriteKeepingTimes(t, load, "<?php eval(1)")
	fs, err := NewCoreIntegrity(env).Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != load {
		t.Errorf("expected the modified file, got:\n%s", messages(fs))
	}
	// Deleted files are reported, not taken from the cache.
	os.Remove(load)
	fs, _ = NewCoreIntegrity(env).Run(context.Background(), site)
	identified(t, fs)
	if len(fs) != 1 || !strings.Contains(fs[0].Message, "missing") {
		t.Errorf("expected the missing file, got:\n%s", messages(fs))
	}
}

func TestUploadsCacheSeesFilesChangedBetweenScans(t *testing.T) {
	env := NewEnv()
	env.StateDir = t.TempDir()
	content := t.TempDir()
	photo := filepath.Join(content, "uploads", "2026", "12", "photo.jpg")
	write(t, photo, "\xff\xd8\xff\xe0 jpeg data, nothing else")
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}

	if fs, err := NewUploadsPHP(env).Run(context.Background(), site); err != nil || len(fs) != 0 {
		t.Fatalf("first scan: %v\n%s", err, messages(fs))
	}
	if entries, _ := os.ReadDir(filepath.Join(env.StateDir, "uploads-state")); len(entries) != 1 {
		t.Fatalf("expected one state file, got %d", len(entries))
	}
	// Unchanged: the cached result is used, and stays clean.
	if fs, _ := NewUploadsPHP(env).Run(context.Background(), site); len(fs) != 0 {
		t.Fatalf("second scan:\n%s", messages(fs))
	}
	rewriteKeepingTimes(t, photo, "<?php system($_GET['c']); ?>")
	fs, err := NewUploadsPHP(env).Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != photo || fs[0].Severity != findings.Critical {
		t.Errorf("expected the disguised payload, got:\n%s", messages(fs))
	}
}

// markUploadsChecked records a complete check of uploads in the future, so
// that every existing file counts as already checked.
func markUploadsChecked(t *testing.T, env *Env, site discovery.Site, flagged map[string]fileKey) {
	t.Helper()
	s := loadUploadsState(siteCachePath(filepath.Join(env.StateDir, "uploads-state"), site.WebRoot))
	s.save(true, time.Now().Add(time.Hour), flagged)
}

func TestUploadsSkipsFilesUnchangedSinceTheLastCheck(t *testing.T) {
	env := NewEnv()
	env.StateDir = t.TempDir()
	content := t.TempDir()
	up := filepath.Join(content, "uploads", "2026", "12")
	clean := filepath.Join(up, "clean.jpg")
	known := filepath.Join(up, "known.ico")
	write(t, clean, "<?php system($_GET['c']);")
	write(t, known, "<?php system($_GET['c']);")
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	info, _ := os.Stat(known)
	markUploadsChecked(t, env, site, map[string]fileKey{known: fileKeyOf(info)})

	// clean.jpg was "checked" clean and has not changed: not read again.
	// known.ico was flagged: still reported, without reading it.
	fs, err := NewUploadsPHP(env).Run(context.Background(), site)
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != known {
		t.Fatalf("expected only the flagged file, got:\n%s", messages(fs))
	}
	// That run moved the mark to its own start less the margin, which is
	// before the files were written: the next run reads them both.
	if fs, _ = NewUploadsPHP(env).Run(context.Background(), site); len(fs) != 2 {
		t.Fatalf("second run:\n%s", messages(fs))
	}
}

func TestUploadsIncompleteRunKeepsTheMark(t *testing.T) {
	s := &uploadsState{path: filepath.Join(t.TempDir(), "s.gob"), Checked: 42}
	s.save(false, time.Now(), nil)
	if got := loadUploadsState(s.path).Checked; got != 42 {
		t.Errorf("an incomplete run moved the mark to %d", got)
	}
	s.save(true, time.Now(), nil)
	if got := loadUploadsState(s.path).Checked; got <= 42 || got > time.Now().Add(-uploadsMargin).UnixNano() {
		t.Errorf("a complete run should set the mark to its start less the margin, got %d", got)
	}
}

func TestUploadsStateIgnoresOtherVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.gob")
	writeGob(path, uploadsState{Version: "uploads-sniff-0", Checked: 42})
	if got := loadUploadsState(path).Checked; got != 0 {
		t.Errorf("state of other sniffing code reused (mark %d)", got)
	}
}

func TestFileCacheIgnoresOtherVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.gob")
	c := loadFileCache(path, uploadsCacheVersion)
	c.put("/srv/site/a.jpg", fileKey{Size: 1}, "php")
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadFileCache(path, uploadsCacheVersion).get("/srv/site/a.jpg", fileKey{Size: 1}); !ok {
		t.Error("the same version should reuse the entry")
	}
	if _, ok := loadFileCache(path, coreCacheVersion).get("/srv/site/a.jpg", fileKey{Size: 1}); ok {
		t.Error("another version must not reuse the entry")
	}
}

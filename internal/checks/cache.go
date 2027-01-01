package checks

import (
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// fileKey identifies a version of a file: if any field changes, the file is
// read again.
type fileKey struct {
	Size  int64
	Mtime int64
	Ctime int64
	Ino   uint64
}

type cacheEntry struct {
	Key fileKey
	// Result is the signature found ("" when the file is clean).
	Result string
	// seen marks the files found in this run (not saved: unexported).
	seen bool
}

// fileCache remembers the result of reading each file, so that later scans
// only read new or changed files. It is an optimisation: when it cannot be
// loaded or saved, every file is simply read.
type fileCache struct {
	path    string
	version string
	mu      sync.Mutex
	entries map[string]cacheEntry
	dirty   bool
}

// cacheVersion changes whenever the signatures change, so that results
// computed with older signatures are discarded: a test fails when
// signatures.go changes without a new value.
const cacheVersion = "signatures-3"

// coreCacheVersion and uploadsCacheVersion version the caches of the core
// file hashes and of the uploads check. An MD5 never changes meaning, so the
// first changes only with the format of the entries; the second changes
// whenever sniff.go changes (a test fails otherwise).
const (
	coreCacheVersion    = "core-md5-1"
	uploadsCacheVersion = "uploads-sniff-2"
)

// siteCachePath returns the cache file of a site in dir ("" when there is
// no state directory).
func siteCachePath(dir, key string) string {
	if dir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(sum[:8])+".gob")
}

// cacheMaxAge is how long the cache of a site that is no longer scanned is
// kept.
const cacheMaxAge = 30 * 24 * time.Hour

// pruneCaches removes the caches in dir of sites not scanned for
// cacheMaxAge. Failures only cost a re-read.
func pruneCaches(dir string) {
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > cacheMaxAge {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

type cacheFile struct {
	Version string
	Entries map[string]cacheEntry
}

// loadFileCache reads a cache file written with the same version: results
// computed by other code, or with other YARA rules, are not reused.
func loadFileCache(path, version string) *fileCache {
	c := &fileCache{path: path, version: version, entries: map[string]cacheEntry{}}
	if path == "" {
		return c
	}
	f, err := os.Open(path)
	if err != nil {
		return c
	}
	defer f.Close()
	var cf cacheFile
	if gob.NewDecoder(f).Decode(&cf) == nil && cf.Version == version && cf.Entries != nil {
		c.entries = cf.Entries
	}
	return c
}

func (c *fileCache) get(path string, key fileKey) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[path]
	if !ok || e.Key != key {
		return "", false
	}
	e.seen = true
	c.entries[path] = e
	return e.Result, true
}

func (c *fileCache) put(path string, key fileKey, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[path] = cacheEntry{Key: key, Result: result, seen: true}
	c.dirty = true
}

// save writes the cache, dropping files that were not seen in this run
// (deleted files). An unchanged cache is only touched, so that its age
// tells whether the site is still scanned.
func (c *fileCache) save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return nil
	}
	for p, e := range c.entries {
		if !e.seen {
			delete(c.entries, p)
			c.dirty = true
		}
	}
	if !c.dirty {
		now := time.Now()
		os.Chtimes(c.path, now, now)
		return nil
	}
	if err := writeGob(c.path, cacheFile{Version: c.version, Entries: c.entries}); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

// writeGob writes v to path atomically, creating its directory.
func writeGob(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := gob.NewEncoder(tmp).Encode(v); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

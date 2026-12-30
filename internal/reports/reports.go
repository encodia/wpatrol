// Package reports keeps the full results of the last scans on disk, to be
// read again with wpatrol report: notifications have to be short, and the
// output of a scan is gone once the terminal or the journal is.
package reports

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
)

// Report is a scan as kept on disk: every finding, at every level, as
// found after the ignore patterns of the configuration.
type Report struct {
	Server  string    `json:"server"`
	Version string    `json:"version"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	checks.Report
}

// Entry is a report kept in the directory.
type Entry struct {
	Name string
	Path string
}

const (
	prefix = "scan-"
	suffix = ".json"
	// stamp names reports by the local start time of their scan, so that
	// names sort by date and are readable.
	stamp = "2006-01-02T15-04-05"
)

// Save writes r to dir, readable by its owner only (messages can contain
// logins and emails of administrators), then removes the reports older than
// maxAge. It returns the path written; with maxAge 0 nothing is saved.
func Save(dir string, maxAge time.Duration, r Report) (string, error) {
	if maxAge <= 0 {
		return "", nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	base := prefix + r.Start.Format(stamp)
	path := filepath.Join(dir, base+suffix)
	for i := 2; exists(path); i++ {
		path = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, suffix))
	}
	tmp, err := os.CreateTemp(dir, ".report-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return path, prune(dir, time.Now().Add(-maxAge))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// prune removes the reports written before cutoff (by modification time:
// when their scan ended).
func prune(dir string, cutoff time.Time) error {
	entries, err := List(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		info, err := os.Lstat(e.Path)
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(e.Path); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// List returns the reports in dir, oldest first. A missing directory has
// none.
func List(dir string) ([]Entry, error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		name := de.Name()
		if de.Type().IsRegular() && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			out = append(out, Entry{Name: strings.TrimSuffix(name, suffix), Path: filepath.Join(dir, name)})
		}
	}
	// Names hold the start time: their order is the order of the scans
	// (but for the hour repeated when daylight saving time ends).
	sort.Slice(out, func(i, j int) bool { return less(out[i].Name, out[j].Name) })
	return out, nil
}

// less orders names by time, then by the counter added to names taken.
func less(a, b string) bool {
	if len(a) != len(b) && strings.HasPrefix(b, a) {
		return true
	}
	if len(a) != len(b) && strings.HasPrefix(a, b) {
		return false
	}
	return a < b
}

// Find returns the report named name in dir, as List names it (with or
// without the .json extension); "" is the latest.
func Find(dir, name string) (Entry, error) {
	entries, err := List(dir)
	if err != nil {
		return Entry{}, err
	}
	if len(entries) == 0 {
		return Entry{}, fmt.Errorf("no reports in %s: they are saved by every scan of the whole server", dir)
	}
	if name == "" {
		return entries[len(entries)-1], nil
	}
	name = strings.TrimSuffix(filepath.Base(name), suffix)
	for _, e := range entries {
		if e.Name == name || e.Name == prefix+name {
			return e, nil
		}
	}
	return Entry{}, fmt.Errorf("no report %q in %s (see wpatrol report --list)", name, dir)
}

// Load reads a report.
func Load(path string) (Report, error) {
	var r Report
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

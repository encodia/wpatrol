package notify

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/encodia/wpatrol/internal/findings"
)

// State remembers which problems were already notified, so each problem is
// sent once instead of at every scan.
type State struct {
	// Notified maps a problem's fingerprint to what was notified.
	Notified map[string]Entry `json:"notified"`
	// LastSummary is when the last periodic summary was sent.
	LastSummary time.Time `json:"last_summary,omitempty"`
	// UpdateNotified is the release already announced as available.
	UpdateNotified string `json:"update_notified,omitempty"`
}

// Entry is a notified problem.
type Entry struct {
	Check string    `json:"check"`
	Site  string    `json:"site"`
	First time.Time `json:"first_notified"`
	// Severity is the highest notified (absent in the states of earlier
	// versions and for checks that could not run).
	Severity string `json:"severity,omitempty"`
}

// LoadState reads the state file; a missing file is an empty state.
func LoadState(path string) (*State, error) {
	st := &State{Notified: map[string]Entry{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, err
	}
	if st.Notified == nil {
		st.Notified = map[string]Entry{}
	}
	return st, nil
}

// Save writes the state atomically (temporary file + rename), so an
// interrupted run never leaves a corrupt file behind.
func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Changes is what changed since the last notification.
type Changes struct {
	New       []findings.Finding
	NewErrors []findings.CheckError
	// Resolved counts previously notified problems that are gone.
	Resolved int
}

// Empty reports whether there is nothing to notify.
func (c Changes) Empty() bool {
	return len(c.New) == 0 && len(c.NewErrors) == 0 && c.Resolved == 0
}

// Diff compares the current problems with the state and updates the state
// in memory (Save persists it). Only the problems passed in are considered:
// filter by severity before calling.
//
// failed lists every check that could not run (or ran only partially),
// whether or not it is notified: a problem from a check that failed on a
// site is not "resolved" just because that check produced no result.
func (s *State) Diff(current []findings.Finding, errs, failed []findings.CheckError, now time.Time) Changes {
	var ch Changes
	seen := map[string]bool{}
	for _, f := range current {
		site, _ := findings.Stable(f.Site, "")
		id := f.Identity()
		seen[id] = true
		entry, known := findings.Known(s.Notified, f)
		if !known {
			entry = Entry{Check: f.Check, Site: site, First: now}
		}
		// A problem that got worse is notified again. Only the highest
		// severity counts: one that goes up and down is not news each time.
		before, err := findings.ParseSeverity(entry.Severity)
		if !known || (err == nil && f.Severity > before) {
			ch.New = append(ch.New, f)
		}
		if err != nil || f.Severity > before {
			entry.Severity = f.Severity.String()
		}
		s.Notified[id] = entry
	}
	for _, e := range errs {
		site, _ := findings.Stable(e.Site, "")
		id := e.Identity()
		seen[id] = true
		if _, ok := s.Notified[id]; !ok {
			ch.NewErrors = append(ch.NewErrors, e)
			s.Notified[id] = Entry{Check: e.Check, Site: site, First: now}
		}
	}
	incomplete := map[[2]string]bool{}
	for _, e := range failed {
		site, _ := findings.Stable(e.Site, "")
		incomplete[[2]string{e.Check, site}] = true
	}
	for id, entry := range s.Notified {
		// An error with no site means the check did not run anywhere.
		if seen[id] || incomplete[[2]string{entry.Check, entry.Site}] || incomplete[[2]string{entry.Check, ""}] {
			continue
		}
		delete(s.Notified, id)
		ch.Resolved++
	}
	return ch
}

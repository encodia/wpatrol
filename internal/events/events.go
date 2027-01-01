// Package events writes what each scan found as JSON events, one per line,
// for Wazuh and other log collectors: a summary of every scan, and the
// problems that appear or go away. It is wpatrol's log too.
package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/findings"
)

// Event is one line of the events file.
type Event struct {
	Time time.Time `json:"timestamp"`
	// App is always "wpatrol": collectors filter on it.
	App     string `json:"app"`
	Server  string `json:"server"`
	Version string `json:"version"`
	// Event is "scan", "finding.new", "finding.resolved",
	// "unchecked.new" or "unchecked.resolved".
	Event string `json:"event"`

	// ID identifies the problem: the same in all its events and in reports.
	ID       string `json:"id,omitempty"`
	Severity string `json:"severity,omitempty"`
	Category string `json:"category,omitempty"`
	Check    string `json:"check,omitempty"`
	Site     string `json:"site,omitempty"`
	SiteName string `json:"site_name,omitempty"`
	Path     string `json:"path,omitempty"`
	Message  string `json:"message,omitempty"`
	// Owner is the system user of the site.
	Owner string `json:"owner,omitempty"`
	findings.Details
	// FirstSeen is when a problem was first found (for new problems, the
	// time of the event).
	FirstSeen *time.Time `json:"first_seen,omitempty"`

	// Scan summary.
	Sites      *int           `json:"sites,omitempty"`
	Findings   map[string]int `json:"findings,omitempty"`
	Unchecked  *int           `json:"unchecked,omitempty"`
	Excluded   *int           `json:"excluded,omitempty"`
	DurationMS *int64         `json:"duration_ms,omitempty"`
}

// State remembers the problems of the last scan, to tell new ones from
// old ones and to describe the ones that go away.
type State struct {
	Problems map[string]Problem `json:"problems"`
}

// Problem is a finding or a check error of an earlier scan.
type Problem struct {
	Error     bool      `json:"error,omitempty"`
	Severity  string    `json:"severity,omitempty"`
	Category  string    `json:"category,omitempty"`
	Check     string    `json:"check"`
	Site      string    `json:"site"`
	SiteName  string    `json:"site_name,omitempty"`
	Path      string    `json:"path,omitempty"`
	Message   string    `json:"message"`
	FirstSeen time.Time `json:"first_seen"`
	Owner     string    `json:"owner,omitempty"`
	findings.Details
}

// StateFile is the name of the state in the state directory.
const StateFile = "events-state.json"

func loadState(path string) (*State, error) {
	st := &State{Problems: map[string]Problem{}}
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
	if st.Problems == nil {
		st.Problems = map[string]Problem{}
	}
	return st, nil
}

func (s *State) save(path string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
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

// Run describes a scan.
type Run struct {
	Server, Version string
	Start, End      time.Time
}

// Build compares a report with the state, which it updates, and returns
// the events: the scan summary first, then new and resolved problems. A
// problem of a check that could not run on its site is not resolved.
func Build(st *State, rep checks.Report, run Run) []Event {
	names, owners := map[string]string{}, map[string]string{}
	for _, s := range rep.Sites {
		names[s.WebRoot], owners[s.WebRoot] = s.Name, s.Owner
	}
	now := run.End.Truncate(time.Millisecond)
	base := Event{Time: now, App: "wpatrol", Server: run.Server, Version: run.Version}

	counts := map[string]int{}
	for _, f := range rep.Findings {
		counts[f.Severity.String()]++
	}
	sites, unchecked, ms := len(rep.Sites), len(rep.Errors), run.End.Sub(run.Start).Milliseconds()
	scan := base
	excluded := len(rep.Excluded)
	scan.Event, scan.Sites, scan.Findings, scan.Unchecked, scan.Excluded, scan.DurationMS = "scan", &sites, counts, &unchecked, &excluded, &ms
	out := []Event{scan}

	seen := map[string]bool{}
	for _, f := range rep.Findings {
		id := f.Identity()
		seen[id] = true
		p := Problem{Severity: f.Severity.String(), Category: string(f.Category), Check: f.Check,
			Site: f.Site, SiteName: names[f.Site], Path: f.Path, Message: f.Message, FirstSeen: now,
			Owner: owners[f.Site], Details: f.Details}
		old, known := findings.Known(st.Problems, f)
		worse := false
		if known {
			p.FirstSeen = old.FirstSeen
			// As for notifications, only the highest severity counts.
			if before, err := findings.ParseSeverity(old.Severity); err == nil {
				if worse = f.Severity > before; !worse {
					p.Severity = old.Severity
				}
			}
		}
		st.Problems[id] = p
		if !known || worse {
			out = append(out, p.event(base, id, true))
		}
	}
	failed := map[[2]string]bool{}
	for _, e := range rep.Errors {
		site, _ := findings.Stable(e.Site, "")
		failed[[2]string{e.Check, site}] = true
		id := e.Identity()
		seen[id] = true
		if _, ok := st.Problems[id]; ok {
			continue
		}
		p := Problem{Error: true, Check: e.Check, Site: e.Site, SiteName: names[e.Site], Message: e.Message, FirstSeen: now, Owner: owners[e.Site]}
		st.Problems[id] = p
		out = append(out, p.event(base, id, true))
	}

	ids := make([]string, 0, len(st.Problems))
	for id := range st.Problems {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := st.Problems[id]
		site, _ := findings.Stable(p.Site, "")
		if seen[id] || (!p.Error && (failed[[2]string{p.Check, site}] || failed[[2]string{p.Check, ""}])) {
			continue
		}
		delete(st.Problems, id)
		out = append(out, p.event(base, id, false))
	}
	return out
}

func (p Problem) event(base Event, id string, isNew bool) Event {
	e := base
	kind := "finding"
	if p.Error {
		kind = "unchecked"
	}
	e.Event = kind + ".resolved"
	if isNew {
		e.Event = kind + ".new"
	}
	e.ID, e.Owner, e.Details = id, p.Owner, p.Details
	first := p.FirstSeen
	e.Severity, e.Category, e.Check, e.Site, e.SiteName, e.Path, e.Message, e.FirstSeen = p.Severity, p.Category, p.Check, p.Site, p.SiteName, p.Path, p.Message, &first
	return e
}

// Output is where events go.
type Output interface {
	Write(events []Event) error
}

// Record builds the events of a scan, writes them to every output and
// saves the state. The state is saved only when every output succeeded, so
// that failed events are written again at the next scan.
func Record(stateDir string, rep checks.Report, run Run, outputs []Output) (int, error) {
	if len(outputs) == 0 {
		return 0, nil
	}
	path := filepath.Join(stateDir, StateFile)
	st, err := loadState(path)
	if err != nil {
		return 0, fmt.Errorf("reading %s: %w", path, err)
	}
	evs := Build(st, rep, run)
	for _, o := range outputs {
		if err := o.Write(evs); err != nil {
			return 0, err
		}
	}
	if err := st.save(path); err != nil {
		return 0, err
	}
	return len(evs), nil
}

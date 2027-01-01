package checks

import (
	"encoding/gob"
	"errors"
	"io/fs"
	"os"
	"time"
)

// uploadsMargin is subtracted from the start of a check before it is
// recorded, so that a clock set back a little (NTP) cannot hide a file
// changed just before.
const uploadsMargin = 5 * time.Minute

// uploadsState lets the uploads check skip the media files that have not
// changed since its last complete run, in constant memory: uploads can hold
// millions of files, so no per-file cache is kept.
//
// A file's change time (ctime) is set by the kernel whenever its content,
// name, links or permissions change, and its owner cannot set it back
// (touch only sets the modification time). So a file whose ctime is before
// the start of the last complete check was read by that check and has not
// changed since: its result is the one recorded then, clean unless it is
// among Flagged. New, rewritten, renamed or restored files have a later
// ctime and are read.
type uploadsState struct {
	path string
	// Version is uploadsCacheVersion when the state was written: with
	// other sniffing code every file is read again.
	Version string
	// Checked is the start of the last complete check, less uploadsMargin
	// (Unix nanoseconds; 0: never).
	Checked int64
	// Flagged are the media files found hiding PHP code, with their key.
	Flagged map[string]fileKey
}

func loadUploadsState(path string) *uploadsState {
	s := &uploadsState{path: path}
	if path != "" {
		if f, err := os.Open(path); err == nil {
			var saved uploadsState
			if gob.NewDecoder(f).Decode(&saved) == nil && saved.Version == uploadsCacheVersion {
				s.Checked, s.Flagged = saved.Checked, saved.Flagged
			}
			f.Close()
		}
	}
	return s
}

// sniff reports whether a media file hides PHP code, reading it only when it
// may have changed since the last complete check. Files found are added to
// flagged.
func (s *uploadsState) sniff(path string, d fs.DirEntry, flagged map[string]fileKey) (bool, error) {
	info, err := d.Info()
	if err != nil {
		return false, err
	}
	key := fileKeyOf(info)
	// Without a change time (some platforms) every file is read.
	if key.Ctime != 0 && key.Ctime < s.Checked {
		if k, ok := s.Flagged[path]; !ok || k == key {
			if ok {
				flagged[path] = key
			}
			return ok, nil
		}
	}
	found, err := startsWithPHP(path)
	if err == nil && found {
		flagged[path] = key
	}
	return found, err
}

// save records the files flagged in this run and, after a complete run, its
// start as the new mark. Failures only cost a re-read.
func (s *uploadsState) save(complete bool, started time.Time, flagged map[string]fileKey) {
	if s.path == "" {
		return
	}
	out := uploadsState{Version: uploadsCacheVersion, Checked: s.Checked, Flagged: flagged}
	if complete {
		out.Checked = started.Add(-uploadsMargin).UnixNano()
	} else {
		// The files not reached this time would count as clean: they are
		// older than the mark, which does not move.
		for path, key := range s.Flagged {
			if _, ok := flagged[path]; ok {
				continue
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				flagged[path] = key
			}
		}
	}
	writeGob(s.path, out)
}

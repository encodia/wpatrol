package yara

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// geteuid and owner are replaced in tests.
var (
	geteuid = os.Geteuid
	owner   = ownerOf
)

// source reads rule files, only from where the configuration says.
type source struct {
	// files are the files of the configuration, of any name; roots are its
	// directories, and those of its files. Both without symbolic links.
	files map[string]bool
	roots []string
}

func newSource(paths []string) *source {
	s := &source{files: map[string]bool{}}
	for _, p := range paths {
		// A path that cannot be resolved is reported when it is read.
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		info, err := os.Stat(real)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			s.files[real] = true
			real = filepath.Dir(real)
		}
		s.roots = append(s.roots, real)
	}
	return s
}

// allowed reports whether a file is one of the configuration or a rule file
// in its directories.
func (s *source) allowed(real string) bool {
	if s.files[real] {
		return true
	}
	for _, r := range s.roots {
		if rel, err := filepath.Rel(r, real); err == nil && filepath.IsLocal(rel) {
			return isRuleFile(real)
		}
	}
	return false
}

func isRuleFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yar" || ext == ".yara"
}

// read returns the content of a rule file. Errors never quote the content
// of a file that is not a rule file: they reach the notifications.
func (s *source) read(name string) ([]byte, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	if !s.allowed(real) {
		if real != abs {
			name += " (a link to " + real + ")"
		}
		return nil, fmt.Errorf("%s: not a .yar or .yara file under malware_rules.paths", name)
	}
	// Checked before opening: opening a named pipe would wait forever.
	info, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	if geteuid() == 0 {
		// Once nobody else can change what the name leads to, it cannot
		// change between this check and the opening either.
		if err := trusted(abs); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleFile {
		return nil, fmt.Errorf("%s: larger than %d MB", name, maxRuleFile>>20)
	}
	return data, nil
}

// trusted returns an error when users other than root can change what an
// absolute path leads to: they could turn the rules off, slow every scan, or
// point root to a file that they cannot read. It follows the path one name
// at a time, links included, from the root directory.
func trusted(p string) error {
	const sep = string(filepath.Separator)
	names := func(p string) []string {
		return strings.FieldsFunc(p, func(r rune) bool { return r == filepath.Separator })
	}
	dir, todo, links := sep, names(p), 0
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		switch name {
		case ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		cur := filepath.Join(dir, name)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		uid, known := owner(info)
		if known && uid != 0 {
			return fmt.Errorf("%s: owned by user %d and not by root: rules read by root must be in directories of root", cur, uid)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if links++; links > 40 {
				return fmt.Errorf("%s: too many symbolic links", p)
			}
			target, err := os.Readlink(cur)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) {
				dir = sep
			}
			todo = append(names(target), todo...)
			continue
		}
		perm := info.Mode().Perm()
		// Also with the group of root: with an ACL the bits of the group say
		// what any user of the ACL may do.
		others := perm&0o022 != 0
		// In a sticky directory such as /tmp others cannot replace what
		// belongs to root, but they could add to the rules.
		if others && !(len(todo) > 0 && info.IsDir() && info.Mode()&fs.ModeSticky != 0) {
			return fmt.Errorf("%s: writable by other users (mode %04o): run chmod go-w", cur, perm)
		}
		dir = cur
	}
	return nil
}

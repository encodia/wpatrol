package yara

import (
	"fmt"
	"io"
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

func newSource(paths []string) (*source, error) {
	s := &source{files: map[string]bool{}}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(real)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			s.files[real] = true
			real = filepath.Dir(real)
		}
		s.roots = append(s.roots, real)
	}
	return s, nil
}

// root returns the longest configured directory that contains a file, ""
// when there is none.
func (s *source) root(real string) string {
	best := ""
	for _, r := range s.roots {
		rel, err := filepath.Rel(r, real)
		if err == nil && filepath.IsLocal(rel) && len(r) > len(best) {
			best = r
		}
	}
	return best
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
	root := s.root(real)
	if !s.files[real] && (root == "" || !isRuleFile(real)) {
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
		// The file and its directories, up to the configured one.
		for p := real; ; p = filepath.Dir(p) {
			if err := trusted(p); err != nil {
				return nil, err
			}
			if p == root || p == filepath.Dir(p) {
				break
			}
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

// trusted returns an error when users other than root can change a file or
// directory of rules: they could turn the rules off, or slow every scan.
func trusted(p string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by other users (mode %04o): run chmod go-w", p, info.Mode().Perm())
	}
	if uid, ok := owner(info); ok && uid != 0 {
		return fmt.Errorf("%s: owned by user %d and not by root: run chown root", p, uid)
	}
	return nil
}

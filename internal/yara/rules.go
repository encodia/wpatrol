package yara

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// maxRuleFile bounds the size of a rule file (YARA Forge's largest set is
// a few MB).
const maxRuleFile = 64 << 20

// Rule is a loaded rule.
type Rule struct {
	Name string
	// File is the rule file it comes from: rules of different files may
	// have the same name.
	File string
	Tags []string
	// Meta holds the meta section, numbers and booleans as text.
	Meta map[string]string

	private, global bool
	// disabled rules are evaluated (other rules may use them) but never
	// reported.
	disabled bool
	patterns []*pattern
	cond     expr
	ns       *namespace
}

// namespace holds the global rules of a file: every rule of the file
// matches only when they all match.
type namespace struct{ globals []*Rule }

// Skipped is a rule that was not loaded.
type Skipped struct {
	File, Rule, Reason string
}

// Rules is a set of loaded rule files.
type Rules struct {
	rules []*Rule
	// Skipped lists the rules that could not be loaded, in file order.
	Skipped []Skipped
	// Files is the number of rule files read.
	Files int
	// UnusedDisable lists the disable patterns that match no rule.
	UnusedDisable []string
	digest        string
	filter        *atomFilter
}

// Len is the number of rules that can be reported (loaded, not private,
// not disabled).
func (rs *Rules) Len() int {
	n := 0
	for _, r := range rs.rules {
		if !r.private && !r.disabled {
			n++
		}
	}
	return n
}

// Disabled is the number of rules turned off by the disable patterns.
func (rs *Rules) Disabled() int {
	n := 0
	for _, r := range rs.rules {
		if r.disabled {
			n++
		}
	}
	return n
}

// Digest identifies the rule files and the disable patterns: results
// computed with other rules must not be reused.
func (rs *Rules) Digest() string { return rs.digest }

// Rule returns the i-th loaded rule (as Index gives it), or nil.
func (rs *Rules) Rule(i int) *Rule {
	if i < 0 || i >= len(rs.rules) {
		return nil
	}
	return rs.rules[i]
}

// Match returns the index of the first rule that matches data (the content
// of a file of size bytes; data may be only part of it), or -1.
func (rs *Rules) Match(data []byte, size int64) int {
	s := &scan{data: data, size: size, matches: map[*pattern][]match{}, results: map[*Rule]bool{}}
	if rs.filter != nil {
		s.cand = rs.filter.find(s.lowered())
	}
	for i, r := range rs.rules {
		if r.private || r.disabled {
			continue
		}
		if s.result(r) {
			return i
		}
	}
	return -1
}

func (s *scan) result(r *Rule) bool {
	if v, ok := s.results[r]; ok {
		return v
	}
	// A rule that refers to itself through globals is false while it is
	// being evaluated.
	s.results[r] = false
	ok := r.cond.eval(s).truthy()
	if ok && !r.global {
		for _, g := range r.ns.globals {
			if !s.result(g) {
				ok = false
				break
			}
		}
	}
	s.results[r] = ok
	return ok
}

// Parse reads the rules of one file; name identifies it in Skipped.
func Parse(name string, src []byte) (*Rules, error) {
	rs := &Rules{Files: 1}
	if err := parseFile(name, src, rs, nil); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sum := sha256.Sum256(src)
	rs.digest = hex.EncodeToString(sum[:])
	rs.index()
	return rs, nil
}

// Load reads rule files and directories (their .yar and .yara files, at
// any depth). Rules whose name matches one of the disable patterns
// (path.Match syntax: "SUSP_*") are loaded but never reported.
func Load(paths, disable []string) (*Rules, error) {
	rs := &Rules{}
	h := sha256.New()
	// read is also used for included files, which count in the digest.
	read := func(f string) ([]byte, error) {
		src, err := readLimited(f)
		if err != nil {
			return nil, err
		}
		rs.Files++
		sum := sha256.Sum256(src)
		fmt.Fprintf(h, "%s\x00%x\n", f, sum)
		return src, nil
	}
	included := map[string]bool{}
	for _, p := range paths {
		files, err := ruleFiles(p)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			// A file read through include must not be loaded a second time
			// from a directory: its rules would be duplicated.
			if included[f] {
				continue
			}
			src, err := read(f)
			if err != nil {
				return nil, err
			}
			err = parseFile(f, src, rs, func(name string) ([]byte, error) {
				included[name] = true
				return read(name)
			})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
		}
	}
	for _, pat := range disable {
		if _, err := path.Match(pat, ""); err != nil {
			return nil, fmt.Errorf("invalid pattern %q", pat)
		}
		used := false
		for _, r := range rs.rules {
			if ok, _ := path.Match(pat, r.Name); ok {
				r.disabled, used = true, true
			}
		}
		if !used {
			rs.UnusedDisable = append(rs.UnusedDisable, pat)
		}
		fmt.Fprintf(h, "disable\x00%s\n", pat)
	}
	rs.digest = hex.EncodeToString(h.Sum(nil))
	rs.index()
	return rs, nil
}

func ruleFiles(p string) ([]string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{p}, nil
	}
	var files []string
	err = filepath.WalkDir(p, func(f string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(f))
		if !d.IsDir() && (ext == ".yar" || ext == ".yara") {
			files = append(files, f)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no .yar or .yara files", p)
	}
	sort.Strings(files)
	return files, nil
}

func readLimited(name string) ([]byte, error) {
	f, err := os.Open(name)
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

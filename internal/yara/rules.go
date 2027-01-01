package yara

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// EngineVersion changes with the code of this package, since the same rules
// may then give other results: a test fails when it does not.
const EngineVersion = "2"

// Rule is a loaded rule.
type Rule struct {
	Name string
	// File is the rule file it comes from: rules of different files may
	// have the same name.
	File string
	// Meta holds the values of the meta section in usedMeta, numbers and
	// booleans as text.
	Meta map[string]string

	private, global bool
	// disabled rules are evaluated (other rules may use them) but never
	// reported.
	disabled bool
	patterns []*pattern
	// references is the length of the longest chain of rules it uses.
	references int
	// idx is the position of the rule in its set.
	idx  int
	cond expr
	ns   *namespace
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
	// dropped are the files of which no rule is used, and why.
	dropped []string
	// deadline is when to give up reading rules.
	deadline time.Time
	used     usage
	// order is the order in which rules are tried.
	order       []int
	orderDigest string
	digest      string
	filter      *atomFilter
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

// Prioritise makes Match try first the rules with the highest rank; those
// with the same rank keep the order of the files.
func (rs *Rules) Prioritise(rank func(*Rule) int) {
	ranks := make([]int, len(rs.rules))
	for i, r := range rs.rules {
		ranks[i] = rank(r)
	}
	slices.SortFunc(rs.order, func(a, b int) int { return cmp.Or(cmp.Compare(ranks[b], ranks[a]), cmp.Compare(a, b)) })
	h := sha256.New()
	fmt.Fprintln(h, rs.order)
	rs.orderDigest = hex.EncodeToString(h.Sum(nil))[:16]
}

// late returns an error when reading the rules takes too long.
func (rs *Rules) late() error {
	if time.Now().After(rs.deadline) {
		return fmt.Errorf("the rules take more than %s to read", maxLoadTime)
	}
	return nil
}

// Digest identifies the rule files, the disable patterns and the order in
// which rules are tried: results computed with others must not be reused.
func (rs *Rules) Digest() string { return rs.digest + rs.orderDigest }

// Rule returns the i-th loaded rule (as Index gives it), or nil.
func (rs *Rules) Rule(i int) *Rule {
	if i < 0 || i >= len(rs.rules) {
		return nil
	}
	return rs.rules[i]
}

// File is the content rules are matched on. Of a large file it may hold
// only the beginning and the end: then Data[:Head] is the beginning and
// Data[Tail:] the end, and what conditions say about offsets in the part
// not read is undefined.
type File struct {
	Data []byte
	// Size is the size of the whole file.
	Size int64
	// Head and Tail are 0 when Data is the whole file.
	Head, Tail int
}

// offset returns the offset in the file of Data[i].
func (f *File) offset(i int) int64 {
	if f.Tail > 0 && i >= f.Tail {
		return f.Size - int64(len(f.Data)-i)
	}
	return int64(i)
}

// bytesAt returns the n bytes at an offset of the file, false when they
// were not all read. off and n come from the rules and can be any number:
// they are compared without adding them, which could overflow.
func (f *File) bytesAt(off, n int64) ([]byte, bool) {
	part := f.Data
	if f.Tail > 0 {
		part = f.Data[:f.Head]
		if start := f.offset(f.Tail); off >= start {
			part, off = f.Data[f.Tail:], off-start
		}
	}
	if off < 0 || n < 0 || off > int64(len(part)) || n > int64(len(part))-off {
		return nil, false
	}
	return part[off : off+n], true
}

// Match returns the index of the first rule that matches a file (see
// Prioritise), or -1. An error means that it is not known: the file takes
// too long (ErrLimit), ctx is done, or a bug of this package makes a rule
// panic, which must cost the result of one file and not the scan.
func (rs *Rules) Match(ctx context.Context, f File) (index int, err error) {
	current := "the strings of the rules"
	defer func() {
		switch p := recover().(type) {
		case nil:
		case stop:
			index, err = -1, p.err
			if errors.Is(err, ErrLimit) {
				err = fmt.Errorf("%s: %w", current, err)
			}
		default:
			index, err = -1, fmt.Errorf("internal error matching %s: %v", current, p)
		}
	}()
	s := &scan{File: f, clock: clock{ctx: ctx, deadline: time.Now().Add(maxTime)},
		matches: map[int][]match{}, conds: make([]answer, len(rs.rules)), exist: make([]answer, rs.filter.n)}
	s.cand = rs.filter.find(s.lowered(), &s.clock)
	for _, i := range rs.order {
		r := rs.rules[i]
		if r.private || r.disabled {
			continue
		}
		current = "rule " + r.Name
		s.tick()
		if s.condition(r) && s.globals(r.ns) {
			return i, nil
		}
	}
	// A file is not clean when the time ran out at the last moment.
	s.check()
	return -1, nil
}

// condition evaluates the condition of a rule alone, which is what other
// rules refer to.
func (s *scan) condition(r *Rule) bool {
	a := &s.conds[r.idx]
	if *a == unknown {
		*a = answerOf(r.cond.eval(s).truthy())
	}
	return *a == yes
}

// globals reports whether every global rule of a file matches.
func (s *scan) globals(ns *namespace) bool {
	for _, g := range ns.globals {
		if !s.condition(g) {
			return false
		}
	}
	return true
}

// Parse reads the rules of one file; name identifies it in Skipped.
func Parse(name string, src []byte) (*Rules, error) {
	rs := &Rules{Files: 1, deadline: time.Now().Add(maxLoadTime)}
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
//
// A file that cannot be read does not keep the others from being used: Load
// then returns both the rules and an error that says what is missing. It is
// also an error when there is nothing to look for.
//
// Rule sets are written by others, and wpatrol reads them as root. So
// directories and include only lead to .yar and .yara files under paths,
// and root does not accept files that other users can change.
func Load(paths, disable []string) (*Rules, error) {
	rs := &Rules{deadline: time.Now().Add(maxLoadTime)}
	h := sha256.New()
	var problems []string
	failed := func(err error) { problems = append(problems, cleanError(err).Error()) }
	src := newSource(paths)
	total := 0
	// read is also used for included files, which count in the digest.
	read := func(f string) ([]byte, error) {
		data, err := src.read(f)
		if err != nil {
			return nil, err
		}
		if total += len(data); total > maxRuleBytes {
			return nil, fmt.Errorf("more than %d MB of rules", maxRuleBytes>>20)
		}
		rs.Files++
		fmt.Fprintf(h, "%s\x00%x\n", f, sha256.Sum256(data))
		return data, nil
	}
	included := map[string]bool{}
	for _, p := range paths {
		files, err := ruleFiles(p)
		if err != nil {
			failed(err)
			continue
		}
		for _, f := range files {
			// A file read through include must not be loaded a second time
			// from a directory: its rules would be duplicated.
			if included[f] {
				continue
			}
			names, err := rs.load(f, read)
			if err != nil {
				failed(err)
				continue
			}
			for _, n := range names {
				included[n] = true
			}
		}
	}
	for _, d := range rs.dropped {
		problems = append(problems, clean(d, 300))
	}
	for _, pat := range disable {
		if _, err := path.Match(pat, ""); err != nil {
			failed(fmt.Errorf("invalid pattern %q", pat))
			continue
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
	if rs.Len() == 0 && rs.Disabled() == 0 && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("the rule files have no rule to look for (%d skipped)", len(rs.Skipped)))
	}
	const shown = 3
	if n := len(problems); n > shown {
		problems = append(problems[:shown], fmt.Sprintf("and %d more problems", n-shown))
	}
	if len(problems) > 0 {
		return rs, errors.New(strings.Join(problems, "; "))
	}
	return rs, nil
}

// load adds the rules of a file, all or none, and returns the names of the
// files it includes.
func (rs *Rules) load(f string, read func(string) ([]byte, error)) (names []string, err error) {
	rules, skipped, files, dropped, used := len(rs.rules), len(rs.Skipped), rs.Files, len(rs.dropped), rs.used
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%s: internal error reading the rules: %v", f, p)
		}
		if err != nil {
			clear(rs.rules[rules:])
			rs.rules, rs.Skipped, rs.Files, rs.dropped, rs.used = rs.rules[:rules], rs.Skipped[:skipped], files, rs.dropped[:dropped], used
		}
	}()
	src, err := read(f)
	if err != nil {
		return nil, err
	}
	// What is left of an interrupted download.
	if len(bytes.TrimSpace(src)) == 0 {
		return nil, fmt.Errorf("%s: the file is empty", f)
	}
	err = parseFile(f, src, rs, func(name string) ([]byte, error) {
		names = append(names, name)
		return read(name)
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f, err)
	}
	return names, nil
}

func ruleFiles(p string) ([]string, error) {
	if geteuid() == 0 {
		// Before following it: a link that others can change would lead
		// root to any file.
		if err := trusted(p); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{p}, nil
	}
	// WalkDir does not follow p when it is a symbolic link.
	dir, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, err
	}
	var files []string
	err = filepath.WalkDir(dir, func(f string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && isRuleFile(f) {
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

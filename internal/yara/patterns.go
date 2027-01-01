package yara

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// heavyRegex is the product of file and expression size above which an
	// expression is run so that it can be interrupted, which is slower.
	heavyRegex = 50 << 20
	// maxLiteral bounds the literals taken from regular expressions.
	maxLiteral = 256
)

type patternKind int

const (
	pText patternKind = iota
	pHex
	pRegex
)

// pattern is a string of a rule ($a = ...).
type pattern struct {
	id string
	// key identifies equal strings of different rules.
	key [16]byte
	// idx numbers the strings of a rule set; filtered strings are searched
	// only when their atom is in the file.
	idx      int
	filtered bool
	kind     patternKind
	nocase   bool
	fullword bool
	private  bool
	// variants of a text string: ascii and/or wide, lower-cased when
	// nocase.
	variants [][]byte
	wide     []bool
	hex      []htok
	// anchor is the longest run of plain bytes at a fixed distance
	// (anchorAt) from the start of a hex string: the string can only start
	// that far before it. Empty when there is none.
	anchor   []byte
	anchorAt int
	// first are the bytes a hex string without an anchor can start with
	// (nil: any).
	first *[256]bool
	// regexes of a regular expression: ascii and/or wide.
	regexes []regexVariant
	// branches is the number of variable jumps and alternatives of a hex
	// string; hexSize and regexSize count against the limits.
	branches, hexSize, regexSize int
}

// match is a place where a string is found. Files are read in parts far
// smaller than an int32.
type match struct{ off, length int32 }

type answer uint8

const (
	unknown answer = iota
	no
	yes
)

func answerOf(b bool) answer {
	if b {
		return yes
	}
	return no
}

// scan is the state of matching one file.
type scan struct {
	File
	clock
	// text is the file as regular expressions read it.
	text *text
	// found counts the matches kept.
	found   int
	lower   []byte
	matches map[int][]match
	// conds and exist are what is known of the condition of every rule and
	// of the presence of every string, by their idx.
	conds  []answer
	hashes map[string]string
	exist  []answer
	// cand is what the atom filter found (nil: no filter).
	cand *candidates
}

func (s *scan) lowered() []byte {
	if s.lower == nil {
		s.lower = asciiLower(s.Data)
	}
	return s.lower
}

// asciiLower lower-cases ASCII letters only, keeping every offset (YARA's
// nocase is ASCII-only too).
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// find returns the matches of a string, in order.
func (s *scan) find(p *pattern) []match {
	s.tick()
	if m, ok := s.matches[p.idx]; ok {
		return m
	}
	m := s.search(p, math.MaxInt)
	if s.found += len(m); s.found > maxKeptMatches {
		clear(s.matches)
		s.found = len(m)
	}
	s.matches[p.idx] = m
	return m
}

// exists reports whether a string matches: the search stops at the first
// match, which is all that most conditions need.
func (s *scan) exists(p *pattern) bool {
	if m, ok := s.matches[p.idx]; ok {
		return len(m) > 0
	}
	a := &s.exist[p.idx]
	if *a == unknown {
		*a = answerOf(len(s.search(p, 1)) > 0)
	}
	return *a == yes
}

func (s *scan) search(p *pattern, limit int) []match {
	if p.filtered && s.cand != nil && !s.cand.may[p.idx] {
		return nil
	}
	s.check()
	switch p.kind {
	case pText:
		return p.findText(s, limit)
	case pHex:
		return p.findHex(s, limit)
	case pRegex:
		return p.findRegex(s, limit)
	}
	return nil
}

func (p *pattern) findText(s *scan, limit int) []match {
	hay := s.Data
	if p.nocase {
		hay = s.lowered()
	}
	var out []match
	for v, needle := range p.variants {
		add := func(off int) {
			if !p.fullword || isFullword(s.Data, off, off+len(needle), p.wide[v]) {
				out = append(out, match{int32(off), int32(len(needle))})
			}
		}
		k := textKey(p.idx, v)
		if p.filtered && s.cand != nil && !s.cand.overflow[k] {
			// Only where the filter found the atom of this form.
			for _, x := range s.cand.starts[k] {
				s.tick()
				if len(out) >= limit {
					break
				}
				if off := int(x); off+len(needle) <= len(hay) && bytes.Equal(hay[off:off+len(needle)], needle) {
					add(off)
				}
			}
			continue
		}
		for i := 0; i <= len(hay)-len(needle) && len(out) < limit; {
			j := bytes.Index(hay[i:], needle)
			if j < 0 {
				break
			}
			s.tick()
			add(i + j)
			i += j + 1
		}
	}
	if len(p.variants) > 1 {
		out = inOrder(out)
		out = out[:min(len(out), limit)]
	}
	return out
}

// inOrder sorts the matches of the ascii and wide forms of a string. Where
// both begin it is one match, the longest, as in YARA.
func inOrder(ms []match) []match {
	slices.SortFunc(ms, func(a, b match) int { return cmp.Or(cmp.Compare(a.off, b.off), cmp.Compare(b.length, a.length)) })
	return slices.CompactFunc(ms, func(a, b match) bool { return a.off == b.off })
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// isFullword reports whether data[start:end] is delimited by
// non-alphanumeric characters.
func isFullword(data []byte, start, end int, wide bool) bool {
	before := start - 1
	if wide && before >= 0 && data[before] == 0 {
		before--
	}
	if before >= 0 && isAlnum(data[before]) {
		return false
	}
	return end >= len(data) || !isAlnum(data[end])
}

// regexVariant is a compiled form of a regular expression.
type regexVariant struct {
	re   *regexp.Regexp
	wide bool
	size int
	// next finds the matches after the first when they depend on the
	// character before them (^ and \b): it matches that character too, and
	// its group is the match. Nil when a match depends only on itself.
	next *regexp.Regexp
	// lits are lower-cased pieces of literal text, one of which every
	// match of re contains: when none is in the file, re is not run.
	lits [][]byte
}

// text is a file as regular expressions read it. In YARA they match bytes,
// in Go characters: every byte above 0x7f becomes the character highBytes
// plus its number. Those are Arabic letters: unlike the characters with the
// number of the byte they have no upper case, which YARA only knows for
// ASCII, and like them they take two bytes.
type text struct {
	b []byte
	// marks count the characters that begin before b[0], b[markEvery]...; nil when
	// the offsets are the same, as they are without bytes above 0x7f.
	marks []int32
}

const (
	markEvery = 1024
	highBytes = 0x600
)

// byteRune and runeByte convert between bytes and characters of text.
func byteRune(c byte) rune {
	if c < utf8.RuneSelf {
		return rune(c)
	}
	return highBytes + rune(c)
}

func runeByte(r rune) (byte, bool) {
	if r >= highBytes+utf8.RuneSelf && r <= highBytes+0xff {
		return byte(r - highBytes), true
	}
	return byte(r), r < utf8.RuneSelf
}

func newText(data []byte) *text {
	i := 0
	for i < len(data) && data[i] < utf8.RuneSelf {
		i++
	}
	if i == len(data) {
		return &text{b: data}
	}
	t := &text{b: make([]byte, 0, len(data)+len(data)/4)}
	for off, c := range data {
		if len(t.b) >= markEvery*len(t.marks) {
			t.marks = append(t.marks, int32(off))
		}
		t.b = utf8.AppendRune(t.b, byteRune(c))
	}
	return t
}

// offset returns the offset in the file of the character at b[i].
func (t *text) offset(i int) int {
	if t.marks == nil {
		return i
	}
	k := min(i/markEvery, len(t.marks)-1)
	n := int(t.marks[k])
	for _, c := range t.b[k*markEvery : i] {
		if utf8.RuneStart(c) {
			n++
		}
	}
	return n
}

// textReader gives text to a regular expression, and ends when the time
// does: the caller then stops.
type textReader struct {
	b     []byte
	clock *clock
	n     int
}

func (r *textReader) ReadRune() (rune, int, error) {
	if r.n++; r.n%256 == 0 && (r.clock.ctx.Err() != nil || time.Now().After(r.clock.deadline)) {
		return 0, 0, io.EOF
	}
	if len(r.b) == 0 {
		return 0, 0, io.EOF
	}
	c, size := utf8.DecodeRune(r.b)
	r.b = r.b[size:]
	return c, size, nil
}

// find returns the first match in t.b[pos:].
func (v *regexVariant) find(s *scan, t *text, pos int) (start, end int, ok bool) {
	s.check()
	re, group := v.re, 0
	if pos > 0 && v.next != nil {
		_, size := utf8.DecodeLastRune(t.b[:pos])
		pos -= size
		re, group = v.next, 1
	}
	rest := t.b[pos:]
	heavy := v.size > heavyRegex/(len(rest)+1)
	var loc []int
	// Groups are slower to follow: only next needs its own.
	switch {
	case heavy && group > 0:
		loc = re.FindReaderSubmatchIndex(&textReader{b: rest, clock: &s.clock})
	case heavy:
		loc = re.FindReaderIndex(&textReader{b: rest, clock: &s.clock})
	case group > 0:
		loc = re.FindSubmatchIndex(rest)
	default:
		loc = re.FindIndex(rest)
	}
	if heavy {
		s.check()
	}
	if loc == nil {
		return 0, 0, false
	}
	return pos + loc[2*group], pos + loc[2*group+1], true
}

func (p *pattern) findRegex(s *scan, limit int) []match {
	var out []match
	for i := range p.regexes {
		v := &p.regexes[i]
		if v.lits != nil && !containsAny(s.lowered(), v.lits) {
			continue
		}
		if s.text == nil {
			s.text = newText(s.Data)
		}
		for pos := 0; pos < len(s.text.b) && len(out) < limit; {
			start, end, ok := v.find(s, s.text, pos)
			if !ok || start >= len(s.text.b) {
				break
			}
			if end == start {
				_, size := utf8.DecodeRune(s.text.b[start:])
				pos = start + size
				continue
			}
			pos = end
			off, stop := s.text.offset(start), s.text.offset(end)
			if !p.fullword || isFullword(s.Data, off, stop, v.wide) {
				out = append(out, match{int32(off), int32(stop - off)})
			}
		}
	}
	if len(p.regexes) > 1 {
		out = inOrder(out)
	}
	return out
}

// newTextPattern builds the variants of a text string.
func newTextPattern(id, text string, mods map[string]bool) (*pattern, error) {
	if text == "" {
		return nil, fmt.Errorf("%s: empty string", id)
	}
	p := &pattern{id: id, key: newKey(pText, mods, text), kind: pText, nocase: mods["nocase"], fullword: mods["fullword"], private: mods["private"]}
	b := []byte(text)
	if p.nocase {
		b = asciiLower(b)
	}
	if mods["ascii"] || !mods["wide"] {
		p.variants = append(p.variants, b)
		p.wide = append(p.wide, false)
	}
	if mods["wide"] {
		w := make([]byte, 0, 2*len(b))
		for _, c := range b {
			w = append(w, c, 0)
		}
		p.variants = append(p.variants, w)
		p.wide = append(p.wide, true)
	}
	return p, nil
}

// toRE2 writes a regular expression of YARA for RE2, to be matched on text.
func toRE2(src string) (string, error) {
	var b strings.Builder
	class := false // inside [...]
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			i++
			e := src[i]
			switch {
			case e == 'x':
				if i+2 >= len(src) {
					return "", fmt.Errorf("incomplete \\x")
				}
				n, err := strconv.ParseUint(src[i+1:i+3], 16, 8)
				if err != nil {
					return "", fmt.Errorf("invalid \\x%q", src[i+1:i+3])
				}
				fmt.Fprintf(&b, `\x{%x}`, byteRune(byte(n)))
				i += 2
			case e >= utf8.RuneSelf:
				b.WriteRune(byteRune(e))
			case isAlnum(e) && !strings.ContainsRune("tnrfawWsSdDbB", rune(e)):
				// Of RE2 (\pL, \z, \Q) or back references.
				return "", fmt.Errorf("escape \\%c", e)
			default:
				b.WriteByte(c)
				b.WriteByte(e)
			}
		case c >= utf8.RuneSelf:
			b.WriteRune(byteRune(c))
		case c == '[' && !class:
			class = true
			b.WriteByte(c)
			// A bracket that comes first is part of the class.
			if i+1 < len(src) && src[i+1] == '^' {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(src) && src[i+1] == ']' {
				i++
				b.WriteString(`\]`)
			}
		case c == '[':
			b.WriteString(`\[`) // not [:alpha:]
		case c == ']' && class:
			class = false
			b.WriteByte(c)
		case c == '{' && !class && i+1 < len(src) && src[i+1] == ',':
			b.WriteString("{0") // {,n}
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// newKey identifies a string by all that decides its matches.
func newKey(kind patternKind, mods map[string]bool, src string) [16]byte {
	h := sha256.New()
	fmt.Fprint(h, kind, mods["nocase"], mods["wide"], mods["ascii"], mods["fullword"], "\x00")
	io.WriteString(h, src)
	return [16]byte(h.Sum(nil))
}

func newRegexPattern(id, src, flags string, mods map[string]bool) (*pattern, error) {
	key := newKey(pRegex, mods, flags+"/"+src)
	src, err := toRE2(src)
	if err != nil {
		return nil, unsupported("%s: regular expression with %v", id, err)
	}
	prefix := ""
	if strings.Contains(flags, "i") || mods["nocase"] {
		prefix += "i"
	}
	if strings.Contains(flags, "s") {
		prefix += "s"
	}
	if prefix != "" {
		src = "(?" + prefix + ")" + src
	}
	notRE2 := func(err error) error {
		return unsupported("%s: regular expression not supported by RE2: %v", id, err)
	}
	tree, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil, notRE2(err)
	}
	p := &pattern{id: id, key: key, kind: pRegex, fullword: mods["fullword"], private: mods["private"]}
	add := func(tree *syntax.Regexp, wide bool) error {
		// Before compiling, which takes the memory.
		v := regexVariant{wide: wide, size: regexSize(tree)}
		if v.size > maxRegexSize {
			return unsupported("%s: regular expression too large", id)
		}
		p.regexSize += v.size
		if v.re, err = regexp.Compile(tree.String()); err != nil {
			return notRE2(err)
		}
		if looksBehind(tree) {
			p.regexSize += v.size
			if v.next, err = regexp.Compile(`\A(?s:.)(?s:.*?)(` + tree.String() + `)`); err != nil {
				return notRE2(err)
			}
		}
		v.lits = required(tree.Simplify())
		// A literal and its atom take the memory of a few instructions.
		p.regexSize += regexCost + 2*len(v.lits)
		p.regexes = append(p.regexes, v)
		return nil
	}
	if mods["ascii"] || !mods["wide"] {
		if err := add(tree, false); err != nil {
			return nil, err
		}
	}
	if mods["wide"] {
		w, err := widen(tree)
		if err != nil {
			return nil, unsupported("%s: wide regular expression with %v", id, err)
		}
		if err := add(w, true); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// regexSize is about the number of instructions re compiles to, in which
// x{n} is n times x.
func regexSize(re *syntax.Regexp) int {
	n := 1
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpCharClass:
		n = 1 + len(re.Rune)/8 // ranges take memory too
	case syntax.OpRepeat, syntax.OpConcat:
		n = 0
	}
	for _, sub := range re.Sub {
		n = min(n+regexSize(sub), maxRegexSize+1)
	}
	if re.Op == syntax.OpRepeat {
		n = min(n*max(re.Min, re.Max, 1), maxRegexSize+1)
	}
	return n
}

// looksBehind reports whether a match of re depends on what precedes it.
func looksBehind(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpBeginLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	return slices.ContainsFunc(re.Sub, looksBehind)
}

// widen turns a regular expression into its wide form (UTF-16LE text, as
// YARA's wide modifier): every character is followed by a zero byte.
func widen(re *syntax.Regexp) (*syntax.Regexp, error) {
	zero := &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{0}}
	switch re.Op {
	case syntax.OpLiteral:
		out := &syntax.Regexp{Op: syntax.OpLiteral, Flags: re.Flags}
		for _, r := range re.Rune {
			out.Rune = append(out.Rune, r, 0)
		}
		return out, nil
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{re, zero}}, nil
	case syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpBeginLine, syntax.OpEndLine:
		return nil, fmt.Errorf("%s", re)
	case syntax.OpEmptyMatch, syntax.OpNoMatch, syntax.OpBeginText, syntax.OpEndText:
		return re, nil
	}
	out := *re
	out.Sub = make([]*syntax.Regexp, len(re.Sub))
	for i, sub := range re.Sub {
		w, err := widen(sub)
		if err != nil {
			return nil, err
		}
		out.Sub[i] = w
	}
	out.Sub0 = [1]*syntax.Regexp{}
	return &out, nil
}

func containsAny(hay []byte, lits [][]byte) bool {
	for _, l := range lits {
		if bytes.Contains(hay, l) {
			return true
		}
	}
	return false
}

// maxLits bounds the sets of literals built from alternatives.
const maxLits = 64

// required returns lower-cased literals, one of which every match of re
// contains, or nil when it finds none worth searching (shorter than 2
// bytes). Alternatives give one literal each, and are combined with the
// literals next to them: (ldap|rmi)://x gives "ldap://" and "rmi://".
func required(re *syntax.Regexp) [][]byte {
	f := litFinder{}
	set := f.requiredSet(re)
	if litQuality(set) < 2 {
		return nil
	}
	return set
}

// litFinder remembers what exact found for each part of an expression:
// every level of nesting asks again for the ones below.
type litFinder map[*syntax.Regexp]exactSet

type exactSet struct {
	lits [][]byte
	ok   bool
}

// exact returns every string re can match, when they are few and
// literal.
func (f litFinder) exact(re *syntax.Regexp) ([][]byte, bool) {
	e, known := f[re]
	if !known {
		e.lits, e.ok = f.findExact(re)
		f[re] = e
	}
	return e.lits, e.ok
}

func (f litFinder) findExact(re *syntax.Regexp) ([][]byte, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		lit := make([]byte, len(re.Rune))
		for i, r := range re.Rune {
			c, ok := runeByte(r)
			if !ok {
				return nil, false
			}
			lit[i] = c
		}
		return [][]byte{asciiLower(lit)}, true
	case syntax.OpEmptyMatch:
		return [][]byte{{}}, true
	case syntax.OpCharClass:
		var out [][]byte
		seen := map[byte]bool{}
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] >= utf8.RuneSelf || re.Rune[i+1]-re.Rune[i] > 8 {
				return nil, false
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				c := asciiLower([]byte{byte(r)})[0]
				if !seen[c] {
					seen[c] = true
					out = append(out, []byte{c})
				}
			}
		}
		return out, len(out) > 0 && len(out) <= 16
	case syntax.OpCapture:
		return f.exact(re.Sub[0])
	case syntax.OpQuest:
		sub, ok := f.exact(re.Sub[0])
		return append(slices.Clip(sub), []byte{}), ok && len(sub) < maxLits
	case syntax.OpAlternate:
		var out [][]byte
		for _, sub := range re.Sub {
			set, ok := f.exact(sub)
			if !ok || len(out)+len(set) > maxLits {
				return nil, false
			}
			out = append(out, set...)
		}
		return out, true
	case syntax.OpConcat:
		out := [][]byte{{}}
		for _, sub := range re.Sub {
			set, ok := f.exact(sub)
			if !ok {
				return nil, false
			}
			if out = cross(out, set); out == nil {
				return nil, false
			}
		}
		return out, true
	}
	return nil, false
}

// cross returns every a+b, or nil when there are more than maxLits or they
// are longer than maxLiteral.
func cross(a, b [][]byte) [][]byte {
	if len(a)*len(b) > maxLits {
		return nil
	}
	var out [][]byte
	for _, x := range a {
		for _, y := range b {
			if len(x)+len(y) > maxLiteral {
				return nil
			}
			out = append(out, append(append([]byte{}, x...), y...))
		}
	}
	return out
}

// litQuality is the length of the shortest literal of a set (0 for none):
// a set is only as selective as its shortest literal.
func litQuality(set [][]byte) int {
	if len(set) == 0 {
		return 0
	}
	q := maxAtomLen
	for _, l := range set {
		q = min(q, len(l))
	}
	return q
}

func better(a, b [][]byte) bool {
	qa, qb := litQuality(a), litQuality(b)
	return qa > qb || qa == qb && qa > 0 && len(a) < len(b)
}

func (f litFinder) requiredSet(re *syntax.Regexp) [][]byte {
	if set, ok := f.exact(re); ok {
		return set
	}
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return f.requiredSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return f.requiredSet(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out [][]byte
		for _, sub := range re.Sub {
			set := f.requiredSet(sub)
			if litQuality(set) == 0 || len(out)+len(set) > maxLits {
				return nil
			}
			out = append(out, set...)
		}
		return out
	case syntax.OpConcat:
		// Runs of consecutive exact parts are combined; the best of them
		// and of the other parts is kept.
		var best, run [][]byte
		flush := func() {
			if better(run, best) {
				best = run
			}
			run = nil
		}
		for _, sub := range re.Sub {
			set, ok := f.exact(sub)
			if !ok {
				flush()
				if s := f.requiredSet(sub); better(s, best) {
					best = s
				}
				continue
			}
			if run == nil {
				run = set
			} else if next := cross(run, set); next != nil {
				run = next
			} else {
				flush()
				run = set
			}
		}
		flush()
		return best
	}
	return nil
}

// htok is an element of a hex string: a run of plain bytes, a byte with
// nibble wildcards or negated by ~, a jump [n-m] or alternatives (a|b).
type htok struct {
	kind      uint8
	val, mask byte // hMasked
	not       bool // hMasked
	// wild marks the jumps that stand for ?? bytes, which unlike real jumps
	// may begin and end a string.
	wild bool
	// branch numbers the variable jumps and the alternatives of a string.
	branch   int
	min, max int // hJump; max < 0: unbounded
	lit      []byte
	alts     [][]htok
}

const (
	hBytes uint8 = iota
	hMasked
	hJump
	hAlt
)

func newHexPattern(id, src string, mods map[string]bool) (*pattern, error) {
	for m := range mods {
		if m != "private" {
			return nil, fmt.Errorf("%s: modifier %s is not valid for hex strings", id, m)
		}
	}
	hp := &hexParser{src: src}
	toks, err := hp.seq(0)
	if err == nil && hp.pos < len(hp.src) {
		err = fmt.Errorf("unexpected %q", hp.src[hp.pos])
	}
	if err != nil {
		if IsUnsupported(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: hex string: %w", id, err)
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("%s: empty hex string", id)
	}
	isJump := func(t htok) bool { return t.kind == hJump && !t.wild }
	if isJump(toks[0]) || isJump(toks[len(toks)-1]) {
		return nil, fmt.Errorf("%s: hex string cannot start or end with a jump", id)
	}
	p := &pattern{id: id, key: newKey(pHex, nil, src), kind: pHex, hex: toks, private: mods["private"], hexSize: hp.n}
	if p.branches = numberBranches(toks, 0); p.branches > maxHexBranches {
		return nil, unsupported("%s: hex string with more than %d variable jumps and alternatives", id, maxHexBranches)
	}
	at := 0
	for _, t := range toks {
		if t.kind == hAlt || t.kind == hJump && (t.min != t.max || t.min > maxRuleFile) {
			break
		}
		switch t.kind {
		case hBytes:
			if len(t.lit) > len(p.anchor) {
				p.anchor, p.anchorAt = t.lit, at
			}
			at += len(t.lit)
		case hMasked:
			at++
		case hJump:
			at += t.min
		}
	}
	if set := new([256]bool); len(p.anchor) == 0 && firstBytes(toks, set) {
		p.first = set
	}
	return p, nil
}

// numberBranches numbers the variable jumps and alternatives of toks from n
// and returns the next number.
func numberBranches(toks []htok, n int) int {
	for i := range toks {
		t := &toks[i]
		if t.kind == hAlt || t.kind == hJump && t.min != t.max {
			t.branch = n
			n++
		}
		for _, alt := range t.alts {
			n = numberBranches(alt, n)
		}
	}
	return n
}

// firstBytes adds to set the bytes toks can start with, and reports whether
// they are known.
func firstBytes(toks []htok, set *[256]bool) bool {
	switch t := toks[0]; t.kind {
	case hBytes:
		set[t.lit[0]] = true
	case hMasked:
		for c := range set {
			if (byte(c)&t.mask == t.val) != t.not {
				set[c] = true
			}
		}
	case hAlt:
		for _, alt := range t.alts {
			if !firstBytes(alt, set) {
				return false
			}
		}
	default:
		return false
	}
	return true
}

type hexParser struct {
	src string
	pos int
	n   int // elements read
}

// add appends an element, joining plain bytes, and ?? bytes, to the ones
// before them.
func (h *hexParser) add(toks []htok, t htok) ([]htok, error) {
	if len(toks) > 0 {
		last := &toks[len(toks)-1]
		if t.kind == hBytes && last.kind == hBytes {
			last.lit = append(last.lit, t.lit...)
			return toks, nil
		}
		if t.wild && last.wild {
			last.min++
			last.max++
			return toks, nil
		}
	}
	if h.n++; h.n > maxHexTokens {
		return nil, unsupported("hex string with more than %d wildcards, jumps and alternatives", maxHexTokens)
	}
	return append(toks, t), nil
}

func (h *hexParser) skip() {
	for h.pos < len(h.src) && strings.IndexByte(" \t\r\n", h.src[h.pos]) >= 0 {
		h.pos++
	}
}

func hexNibble(c byte) (val, mask byte, ok bool) {
	switch {
	case c == '?':
		return 0, 0, true
	case c >= '0' && c <= '9':
		return c - '0', 0xf, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, 0xf, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, 0xf, true
	}
	return 0, 0, false
}

// seq parses elements up to "|", ")" or the end. depth counts the
// alternatives it is inside.
func (h *hexParser) seq(depth int) (out []htok, err error) {
	defer func() {
		// Without the spare room left by append.
		out = slices.Clone(out)
		for i := range out {
			out[i].lit = bytes.Clone(out[i].lit)
		}
	}()
	for {
		h.skip()
		if h.pos >= len(h.src) {
			if depth > 0 {
				return nil, fmt.Errorf("unterminated alternative")
			}
			return out, nil
		}
		c := h.src[h.pos]
		switch {
		case c == '|' || c == ')':
			if depth == 0 {
				return nil, fmt.Errorf("unexpected %q", c)
			}
			return out, nil
		case c == '(':
			if depth >= 8 {
				return nil, fmt.Errorf("alternatives nested too deeply")
			}
			h.pos++
			t := htok{kind: hAlt}
			for {
				alt, err := h.seq(depth + 1)
				if err != nil {
					return nil, err
				}
				if len(alt) == 0 {
					return nil, fmt.Errorf("empty alternative")
				}
				t.alts = append(t.alts, alt)
				if h.src[h.pos] == ')' {
					h.pos++
					break
				}
				h.pos++ // "|"
			}
			if out, err = h.add(out, t); err != nil {
				return nil, err
			}
		case c == '[':
			end := strings.IndexByte(h.src[h.pos:], ']')
			if end < 0 {
				return nil, fmt.Errorf("unterminated jump")
			}
			t, err := parseJump(strings.TrimSpace(h.src[h.pos+1 : h.pos+end]))
			if err != nil {
				return nil, err
			}
			h.pos += end + 1
			if out, err = h.add(out, t); err != nil {
				return nil, err
			}
		default:
			not := false
			if c == '~' {
				not = true
				h.pos++
			}
			if h.pos+2 > len(h.src) {
				return nil, fmt.Errorf("incomplete byte")
			}
			hv, hm, ok1 := hexNibble(h.src[h.pos])
			lv, lm, ok2 := hexNibble(h.src[h.pos+1])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("invalid byte %q", h.src[h.pos:h.pos+2])
			}
			mask := hm<<4 | lm
			if not && mask == 0 {
				return nil, fmt.Errorf("~?? is not valid")
			}
			h.pos += 2
			t := htok{kind: hMasked, val: (hv<<4 | lv) & mask, mask: mask, not: not}
			switch {
			case mask == 0:
				t = htok{kind: hJump, min: 1, max: 1, wild: true}
			case mask == 0xff && !not:
				t = htok{kind: hBytes, lit: []byte{t.val}}
			}
			if out, err = h.add(out, t); err != nil {
				return nil, err
			}
		}
	}
}

func parseJump(s string) (htok, error) {
	t := htok{kind: hJump, max: -1}
	lo, hi, ranged := strings.Cut(s, "-")
	var err error
	if lo = strings.TrimSpace(lo); lo != "" {
		if t.min, err = strconv.Atoi(lo); err != nil || t.min < 0 {
			return t, fmt.Errorf("invalid jump [%s]", s)
		}
	}
	switch hi = strings.TrimSpace(hi); {
	case !ranged:
		if lo == "" {
			return t, fmt.Errorf("invalid jump [%s]", s)
		}
		t.max = t.min
	case hi != "":
		if t.max, err = strconv.Atoi(hi); err != nil || t.max < t.min {
			return t, fmt.Errorf("invalid jump [%s]", s)
		}
	}
	return t, nil
}

func (p *pattern) findHex(s *scan, limit int) []match {
	h := &hexSearch{clock: &s.clock, data: s.Data, failed: make([][]uint64, p.branches), from: make([]int, p.branches)}
	for i := range h.from {
		h.from[i] = len(s.Data) + 1
	}
	var out []match
	done := func(pos int) (int, bool) { return pos, true }
	try := func(start int) {
		h.clock.tick()
		if end, ok := h.seq(p.hex, start, done); ok {
			out = append(out, match{int32(start), int32(end - start)})
		}
	}
	if len(p.anchor) > 0 {
		for i := p.anchorAt; i < len(s.Data) && len(out) < limit; {
			j := bytes.Index(s.Data[i:], p.anchor)
			if j < 0 {
				break
			}
			try(i + j - p.anchorAt)
			i += j + 1
		}
		return out
	}
	for start := 0; start < len(s.Data) && len(out) < limit; start++ {
		if p.first == nil || p.first[s.Data[start]] {
			try(start)
		}
	}
	return out
}

// hexSearch looks for a hex string in a file. Whether what follows a branch
// (a variable jump or an alternative) matches at a position does not depend
// on how the search got there, so the positions where it does not are
// remembered: without that, text that almost matches could take the time of
// every combination.
type hexSearch struct {
	clock *clock
	data  []byte
	// failed has a set of positions for each branch.
	failed [][]uint64
	// from is, for each branch, a position from which all have failed.
	from []int
}

// next returns the first position in [pos, hi] not known to fail, or hi+1.
func (h *hexSearch) next(branch, pos, hi int) int {
	set := h.failed[branch]
	if set == nil {
		return pos
	}
	for pos <= hi {
		if w := ^set[pos/64] >> (pos % 64); w != 0 {
			return min(pos+bits.TrailingZeros64(w), hi+1)
		}
		pos = (pos/64 + 1) * 64
		h.clock.tick()
	}
	return hi + 1
}

func (h *hexSearch) fail(branch, pos int) {
	if h.failed[branch] == nil {
		h.failed[branch] = make([]uint64, len(h.data)/64+1)
	}
	h.failed[branch][pos/64] |= 1 << (pos % 64)
}

// seq matches toks at pos, then calls k with the position after them:
// alternatives and jumps backtrack into what follows them.
func (h *hexSearch) seq(toks []htok, pos int, k func(int) (int, bool)) (int, bool) {
	for i := range toks {
		switch t := &toks[i]; t.kind {
		case hBytes:
			if !bytes.HasPrefix(h.data[pos:], t.lit) {
				return 0, false
			}
			pos += len(t.lit)
		case hMasked:
			if pos >= len(h.data) || (h.data[pos]&t.mask == t.val) == t.not {
				return 0, false
			}
			pos++
		case hJump:
			// Compared with what is left and never added to pos first: a
			// jump can be as large as an int.
			left := len(h.data) - pos
			if t.min > left {
				return 0, false
			}
			if t.min == t.max {
				pos += t.min
				continue
			}
			lo, hi := pos+t.min, len(h.data)
			if t.max >= 0 && t.max < left {
				hi = pos + t.max
			}
			toEnd := hi == len(h.data)
			hi = min(hi, h.from[t.branch]-1)
			for n := h.next(t.branch, lo, hi); n <= hi; n = h.next(t.branch, n+1, hi) {
				h.clock.tick()
				if end, ok := h.seq(toks[i+1:], n, k); ok {
					return end, true
				}
				h.fail(t.branch, n)
			}
			if toEnd {
				h.from[t.branch] = min(h.from[t.branch], lo)
			}
			return 0, false
		case hAlt:
			return h.alt(t, toks[i+1:], pos, k)
		}
	}
	return k(pos)
}

// alt matches one of the alternatives of t at pos, and then rest. It is
// apart from seq so that only alternatives pay for the closure.
func (h *hexSearch) alt(t *htok, rest []htok, pos int, k func(int) (int, bool)) (int, bool) {
	next := func(p int) (int, bool) {
		h.clock.tick()
		if h.next(t.branch, p, p) > p {
			return 0, false
		}
		end, ok := h.seq(rest, p, k)
		if !ok {
			h.fail(t.branch, p)
		}
		return end, ok
	}
	for _, alt := range t.alts {
		if end, ok := h.seq(alt, pos, next); ok {
			return end, true
		}
	}
	return 0, false
}

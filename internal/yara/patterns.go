package yara

import (
	"bytes"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// maxMatches bounds the matches recorded for a string in a file (YARA
	// stops at a million); counts above it are reported as maxMatches.
	maxMatches = 10000
	// hexBudget bounds the steps spent matching a hex string on a file, so
	// that jumps and alternatives cannot make a scan crawl.
	hexBudget = 1 << 20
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
}

type match struct{ off, length int }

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
	lower   []byte
	matches map[*pattern][]match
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

// find returns the matches of a string (up to maxMatches).
func (s *scan) find(p *pattern) []match {
	if m, ok := s.matches[p]; ok {
		return m
	}
	m := s.search(p, maxMatches)
	s.matches[p] = m
	return m
}

// exists reports whether a string matches: the search stops at the first
// match, which is all that most conditions need.
func (s *scan) exists(p *pattern) bool {
	if m, ok := s.matches[p]; ok {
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
	switch p.kind {
	case pText:
		return p.findText(s, limit)
	case pHex:
		return p.findHex(s.Data, limit)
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
				out = append(out, match{off, len(needle)})
			}
		}
		k := textKey(p.idx, v)
		if p.filtered && s.cand != nil && !s.cand.overflow[k] {
			// Only where the filter found the atom of this form.
			for _, x := range s.cand.starts[k] {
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
			add(i + j)
			i += j + 1
		}
	}
	if len(p.variants) > 1 {
		sort.Slice(out, func(a, b int) bool { return out[a].off < out[b].off })
		out = out[:min(len(out), limit)]
	}
	return out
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
	// lits are lower-cased pieces of literal text, one of which every
	// match of re contains: when none is in the file, re is not run.
	lits [][]byte
}

func (p *pattern) findRegex(s *scan, limit int) []match {
	var out []match
	for _, v := range p.regexes {
		if v.lits != nil && !containsAny(s.lowered(), v.lits) {
			continue
		}
		if len(out) >= limit {
			break
		}
		n := limit
		if p.fullword {
			n = maxMatches // matches that are not full words are dropped
		}
		for _, loc := range v.re.FindAllIndex(s.Data, n) {
			if loc[1] == loc[0] {
				continue
			}
			if !p.fullword || isFullword(s.Data, loc[0], loc[1], v.wide) {
				out = append(out, match{loc[0], loc[1] - loc[0]})
			}
		}
	}
	if len(p.regexes) > 1 {
		sort.Slice(out, func(a, b int) bool { return out[a].off < out[b].off })
	}
	return out
}

// newTextPattern builds the variants of a text string.
func newTextPattern(id, text string, mods map[string]bool) (*pattern, error) {
	if text == "" {
		return nil, fmt.Errorf("%s: empty string", id)
	}
	p := &pattern{id: id, kind: pText, nocase: mods["nocase"], fullword: mods["fullword"], private: mods["private"]}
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

var (
	// \x80-\xff mean bytes in YARA and code points in Go, which reads the
	// file as UTF-8: such expressions would silently match something else.
	reHighByte = regexp.MustCompile(`\\x[89a-fA-F][0-9a-fA-F]`)
	// {,n} (YARA) is {0,n} for RE2.
	reOpenRepeat = regexp.MustCompile(`\{,(\d+)\}`)
)

func newRegexPattern(id, src, flags string, mods map[string]bool) (*pattern, error) {
	if reHighByte.MatchString(src) || !utf8.ValidString(src) {
		return nil, unsupported("%s: regular expression with bytes above 0x7f", id)
	}
	src = reOpenRepeat.ReplaceAllString(src, "{0,$1}")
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
	if _, err := regexp.Compile(src); err != nil {
		return nil, unsupported("%s: regular expression not supported by RE2: %v", id, err)
	}
	tree, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil, unsupported("%s: regular expression not supported by RE2: %v", id, err)
	}
	p := &pattern{id: id, kind: pRegex, fullword: mods["fullword"], private: mods["private"]}
	add := func(tree *syntax.Regexp, wide bool) error {
		re, err := regexp.Compile(tree.String())
		if err != nil {
			return unsupported("%s: regular expression not supported by RE2: %v", id, err)
		}
		v := regexVariant{re: re, wide: wide}
		v.lits = required(tree.Simplify())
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

// widen turns a regular expression into its wide form (UTF-16LE text, as
// YARA's wide modifier): every character is followed by a zero byte.
func widen(re *syntax.Regexp) (*syntax.Regexp, error) {
	zero := &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{0}}
	switch re.Op {
	case syntax.OpLiteral:
		out := &syntax.Regexp{Op: syntax.OpLiteral, Flags: re.Flags}
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return nil, fmt.Errorf("characters above 0x7f")
			}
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
	set := requiredSet(re)
	if litQuality(set) < 2 {
		return nil
	}
	return set
}

// exact returns every string re can match, when they are few and
// literal.
func exact(re *syntax.Regexp) ([][]byte, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf && re.Flags&syntax.FoldCase != 0 {
				return nil, false
			}
		}
		return [][]byte{asciiLower([]byte(string(re.Rune)))}, true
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
		return exact(re.Sub[0])
	case syntax.OpQuest:
		sub, ok := exact(re.Sub[0])
		return append(sub, []byte{}), ok && len(sub) < maxLits
	case syntax.OpAlternate:
		var out [][]byte
		for _, sub := range re.Sub {
			set, ok := exact(sub)
			if !ok || len(out)+len(set) > maxLits {
				return nil, false
			}
			out = append(out, set...)
		}
		return out, true
	case syntax.OpConcat:
		out := [][]byte{{}}
		for _, sub := range re.Sub {
			set, ok := exact(sub)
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

// cross returns every a+b, or nil when there are more than maxLits.
func cross(a, b [][]byte) [][]byte {
	if len(a)*len(b) > maxLits {
		return nil
	}
	var out [][]byte
	for _, x := range a {
		for _, y := range b {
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

func requiredSet(re *syntax.Regexp) [][]byte {
	if set, ok := exact(re); ok {
		return set
	}
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return requiredSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredSet(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out [][]byte
		for _, sub := range re.Sub {
			set := requiredSet(sub)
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
			set, ok := exact(sub)
			if !ok {
				flush()
				if s := requiredSet(sub); better(s, best) {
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
	wild     bool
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

// maxHexTokens bounds the elements of a hex string, which bound the depth
// of the recursion that matches it. A run of plain bytes counts as one.
const maxHexTokens = 10000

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
	p := &pattern{id: id, kind: pHex, hex: toks, private: mods["private"]}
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

func (p *pattern) findHex(data []byte, limit int) []match {
	// Every start costs at least a step: the budget is for the others.
	budget := hexBudget + 2*len(data)
	var out []match
	done := func(pos int) (int, bool) { return pos, true }
	try := func(start int) {
		if end, ok := hexSeq(p.hex, data, start, &budget, done); ok {
			out = append(out, match{start, end - start})
		}
	}
	if len(p.anchor) > 0 {
		for i := p.anchorAt; i < len(data) && len(out) < limit && budget > 0; {
			j := bytes.Index(data[i:], p.anchor)
			if j < 0 {
				break
			}
			try(i + j - p.anchorAt)
			i += j + 1
		}
		return out
	}
	for start := 0; start < len(data) && len(out) < limit && budget > 0; start++ {
		if p.first == nil || p.first[data[start]] {
			try(start)
		}
	}
	return out
}

// hexSeq matches toks at pos, then calls k with the position after them:
// alternatives and jumps backtrack into what follows them.
func hexSeq(toks []htok, data []byte, pos int, budget *int, k func(int) (int, bool)) (int, bool) {
	for i := range toks {
		if *budget--; *budget <= 0 {
			return 0, false
		}
		switch t := &toks[i]; t.kind {
		case hBytes:
			if !bytes.HasPrefix(data[pos:], t.lit) {
				return 0, false
			}
			pos += len(t.lit)
		case hMasked:
			if pos >= len(data) || (data[pos]&t.mask == t.val) == t.not {
				return 0, false
			}
			pos++
		case hJump:
			// Compared with what is left and never added to pos first: a
			// jump can be as large as an int.
			left := len(data) - pos
			if t.min > left {
				return 0, false
			}
			if t.min == t.max {
				pos += t.min
				continue
			}
			hi := left
			if t.max >= 0 {
				hi = min(t.max, left)
			}
			for n := t.min; n <= hi && *budget > 0; n++ {
				if end, ok := hexSeq(toks[i+1:], data, pos+n, budget, k); ok {
					return end, true
				}
			}
			return 0, false
		case hAlt:
			return hexAlt(t.alts, toks[i+1:], data, pos, budget, k)
		}
	}
	return k(pos)
}

// hexAlt matches one of alts at pos, and then rest. It is apart from hexSeq
// so that only alternatives pay for the closure.
func hexAlt(alts [][]htok, rest []htok, data []byte, pos int, budget *int, k func(int) (int, bool)) (int, bool) {
	next := func(p int) (int, bool) { return hexSeq(rest, data, p, budget, k) }
	for _, alt := range alts {
		if end, ok := hexSeq(alt, data, pos, budget, next); ok {
			return end, true
		}
	}
	return 0, false
}

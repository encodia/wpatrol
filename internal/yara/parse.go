package yara

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// unsupportedError marks valid YARA that this package does not implement:
// the rule is skipped and the rest of the file is loaded.
type unsupportedError struct{ msg string }

func (e *unsupportedError) Error() string { return e.msg }

func unsupported(format string, args ...any) error {
	return &unsupportedError{fmt.Sprintf(format, args...)}
}

// IsUnsupported reports whether err is about a YARA feature this package
// does not implement, rather than a syntax error.
func IsUnsupported(err error) bool {
	var u *unsupportedError
	return errors.As(err, &u)
}

// fileParser reads the rules of one file, which form a namespace: rules
// refer to the rules defined before them in the same file.
type fileParser struct {
	file string
	lex  *lexer
	// toks are the tokens read and not yet dropped, pos the current one.
	toks    []token
	pos     int
	rules   map[string]*Rule
	skipped map[string]bool
	ns      *namespace
	out     *Rules
	// read returns the content of an included file (nil: include is an
	// error). including lists the files being read, against cycles, and
	// included those already read: reading them again would only define the
	// same rules twice.
	read      func(path string) ([]byte, error)
	including []string
	included  map[string]bool
	// skippedGlobal is a global rule that could not be loaded: it would
	// have restricted every rule of the file, so none can be used.
	skippedGlobal string
}

func parseFile(file string, src []byte, out *Rules, read func(string) ([]byte, error)) error {
	fp := &fileParser{file: file, lex: newLexer(string(src)), rules: map[string]*Rule{}, skipped: map[string]bool{},
		ns: &namespace{}, out: out, read: read, including: []string{file}, included: map[string]bool{}}
	if err := fp.parse(); err != nil {
		return err
	}
	if fp.skippedGlobal != "" {
		kept := out.rules[:0]
		for _, r := range out.rules {
			if r.ns != fp.ns {
				kept = append(kept, r)
				continue
			}
			out.Skipped = append(out.Skipped, Skipped{File: r.File, Rule: r.Name,
				Reason: "global rule " + fp.skippedGlobal + " of the same file not loaded"})
		}
		clear(out.rules[len(kept):])
		out.rules = kept
		out.dropped = append(out.dropped, fmt.Sprintf("%s: global rule %s could not be loaded, so no rule of the file is used", file, fp.skippedGlobal))
	}
	return nil
}

// at returns the n-th token after the current one, reading it if needed.
func (fp *fileParser) at(n int) (token, error) {
	for len(fp.toks) <= fp.pos+n {
		t, err := fp.lex.scan()
		if err != nil {
			return token{}, err
		}
		fp.toks = append(fp.toks, t)
	}
	return fp.toks[fp.pos+n], nil
}

// drop forgets the tokens before the current one.
func (fp *fileParser) drop() {
	n := copy(fp.toks, fp.toks[fp.pos:])
	fp.toks, fp.pos = fp.toks[:n], 0
}

// include reads another file into this namespace, as YARA does: its path
// is relative to the file that includes it.
func (fp *fileParser) include(line int, name string) error {
	if fp.read == nil {
		return fmt.Errorf("line %d: include is not supported here", line)
	}
	if !filepath.IsAbs(name) {
		name = filepath.Join(filepath.Dir(fp.file), name)
	}
	name = filepath.Clean(name)
	if len(fp.including) >= maxIncludeDepth {
		return fmt.Errorf("line %d: includes nested too deeply", line)
	}
	for _, f := range fp.including {
		if f == name {
			return fmt.Errorf("line %d: %s includes itself", line, name)
		}
	}
	if fp.included[name] {
		return nil
	}
	fp.included[name] = true
	src, err := fp.read(name)
	if err != nil {
		return fmt.Errorf("line %d: %w", line, err)
	}
	file, lex, toks, pos := fp.file, fp.lex, fp.toks, fp.pos
	fp.file, fp.lex, fp.toks, fp.pos = name, newLexer(string(src)), nil, 0
	fp.including = append(fp.including, name)
	err = fp.parse()
	fp.including = fp.including[:len(fp.including)-1]
	fp.file, fp.lex, fp.toks, fp.pos = file, lex, toks, pos
	if err != nil && !strings.HasPrefix(err.Error(), name+": ") {
		err = fmt.Errorf("%s: %w", name, err)
	}
	return err
}

func (fp *fileParser) parse() error {
	for {
		fp.drop()
		t, err := fp.at(0)
		if err != nil {
			return err
		}
		switch {
		case t.kind == tEOF:
			return nil
		case t.is(tIdent, "import"), t.is(tIdent, "include"):
			arg, err := fp.at(1)
			if err != nil {
				return err
			}
			if arg.kind != tText {
				return fmt.Errorf("line %d: %s without a name", t.line, t.text)
			}
			if t.text == "include" {
				if err := fp.include(t.line, arg.text); err != nil {
					return err
				}
			}
			fp.pos += 2
		case t.is(tIdent, "private"), t.is(tIdent, "global"), t.is(tIdent, "rule"):
			if err := fp.rule(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("line %d: unexpected %s", t.line, t)
		}
	}
}

// rule reads one rule. A rule that cannot be loaded is recorded in Skipped;
// only an error that leaves the rest of the file unreadable is returned.
func (fp *fileParser) rule() error {
	r := &Rule{File: fp.file, Meta: map[string]string{}, ns: fp.ns}
	t, err := fp.at(0)
	// advance moves to the next token.
	advance := func() {
		if err == nil {
			fp.pos++
			t, err = fp.at(0)
		}
		// Only this rule is in toks.
		if err == nil && fp.pos > maxRuleTokens {
			err = fmt.Errorf("line %d: rule too long", t.line)
		}
	}
	for ; err == nil; advance() {
		if t.is(tIdent, "private") {
			r.private = true
		} else if t.is(tIdent, "global") {
			r.global = true
		} else {
			break
		}
	}
	if err != nil {
		return err
	}
	if !t.is(tIdent, "rule") {
		return fmt.Errorf("line %d: expected rule, found %s", t.line, t)
	}
	line := t.line
	if advance(); err != nil {
		return err
	}
	if t.kind != tIdent || keywords[t.text] || t.text[0] >= '0' && t.text[0] <= '9' {
		return fmt.Errorf("line %d: invalid rule name %s", t.line, t)
	}
	if len(t.text) > maxName {
		return fmt.Errorf("line %d: rule name longer than %d characters", t.line, maxName)
	}
	if err := fp.out.late(); err != nil {
		return err
	}
	if fp.out.used.rules++; fp.out.used.rules > maxRules {
		return fmt.Errorf("line %d: more than %d rules in total", t.line, maxRules)
	}
	// Cloned, as everything that is kept: a piece of the source would keep
	// the whole file in memory.
	r.Name = strings.Clone(t.text)
	if advance(); err == nil && t.is(tPunct, ":") {
		for advance(); err == nil && t.kind == tIdent; advance() {
			// Tags are not used.
		}
	}
	if err != nil {
		return err
	}
	if !t.is(tPunct, "{") {
		return fmt.Errorf("line %d: expected { after rule %s", t.line, r.Name)
	}
	start := fp.pos + 1
	for depth := 0; ; advance() {
		if err != nil {
			return err
		}
		if t.kind == tEOF {
			return fmt.Errorf("line %d: rule %s is not closed", line, r.Name)
		}
		if t.is(tPunct, "{") {
			depth++
		} else if t.is(tPunct, "}") {
			if depth--; depth == 0 {
				break
			}
		}
	}
	// The closing brace becomes the end of the body.
	fp.toks[fp.pos] = token{kind: tEOF, line: t.line}
	fp.pos++
	body := fp.toks[start:fp.pos]

	if _, dup := fp.rules[r.Name]; dup {
		fp.skip(r.Name, "a rule with the same name comes before it in the file")
		return nil
	}
	if _, dup := fp.skipped[r.Name]; dup {
		fp.skip(r.Name, "a rule with the same name comes before it in the file")
		return nil
	}
	bp := &bodyParser{fp: fp, toks: body, rule: r, patterns: map[string]*pattern{}}
	if err := bp.parse(); err != nil {
		reason := err.Error()
		if !IsUnsupported(err) {
			reason = "syntax error: " + reason
		}
		fp.skip(r.Name, reason)
		if r.global && fp.skippedGlobal == "" {
			fp.skippedGlobal = r.Name
		}
		return nil
	}
	fp.rules[r.Name] = r
	if r.global {
		fp.ns.globals = append(fp.ns.globals, r)
	}
	fp.out.rules = append(fp.out.rules, r)
	return nil
}

func (fp *fileParser) skip(name, reason string) {
	reason = clean(reason, 200)
	fp.skipped[name] = true
	fp.out.Skipped = append(fp.out.Skipped, Skipped{File: fp.file, Rule: name, Reason: reason})
}

var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`all and any ascii at base64 base64wide condition contains defined
		endswith entrypoint false filesize for fullword global icontains iendswith iequals import in
		include int16 int16be int32 int32be int8 int8be istartswith matches meta nocase none not of or
		private rule startswith strings them true uint16 uint16be uint32 uint32be uint8 uint8be wide xor`) {
		keywords[k] = true
	}
}

// bodyParser reads meta, strings and condition of a rule.
type bodyParser struct {
	fp       *fileParser
	toks     []token
	pos      int
	rule     *Rule
	patterns map[string]*pattern
	anon     int
	// depth and operators are counted against maxDepth and maxOperators.
	depth, operators int
}

// nest counts a level of nesting; the caller undoes it with bp.depth--.
func (bp *bodyParser) nest() error {
	if err := add(&bp.fp.out.used.terms, 1, maxTerms, "terms of conditions"); err != nil {
		return err
	}
	if bp.depth++; bp.depth > maxDepth {
		return unsupported("condition nested more than %d levels deep", maxDepth)
	}
	return nil
}

func (bp *bodyParser) peek() token { return bp.toks[bp.pos] }
func (bp *bodyParser) peekAt(n int) token {
	if bp.pos+n < len(bp.toks) {
		return bp.toks[bp.pos+n]
	}
	return bp.toks[len(bp.toks)-1]
}

func (bp *bodyParser) next() token {
	t := bp.toks[bp.pos]
	if t.kind != tEOF {
		bp.pos++
	}
	return t
}

func (bp *bodyParser) expect(kind tokenKind, text string) error {
	t := bp.next()
	if !t.is(kind, text) {
		return fmt.Errorf("line %d: expected %q, found %s", t.line, text, t)
	}
	return nil
}

func (bp *bodyParser) section(name string) bool {
	if bp.peek().is(tIdent, name) && bp.peekAt(1).is(tPunct, ":") {
		bp.pos += 2
		return true
	}
	return false
}

func (bp *bodyParser) parse() error {
	if bp.section("meta") {
		for bp.peek().kind == tIdent && bp.peekAt(1).is(tPunct, "=") {
			key := bp.next().text
			bp.next()
			v := bp.next()
			var val string
			switch {
			case v.kind == tText:
				val = v.text
			case v.kind == tNumber:
				val = strconv.FormatInt(v.num, 10)
			case v.is(tPunct, "-") && bp.peek().kind == tNumber:
				val = "-" + strconv.FormatInt(bp.next().num, 10)
			case v.is(tIdent, "true"), v.is(tIdent, "false"):
				val = v.text
			default:
				return fmt.Errorf("line %d: invalid value of meta %s", v.line, key)
			}
			if _, ok := bp.rule.Meta[key]; !ok && usedMeta[key] {
				bp.rule.Meta[strings.Clone(key)] = clean(val, 1000)
			}
		}
	}
	if bp.section("strings") {
		for bp.peek().kind == tString {
			if err := bp.stringDef(); err != nil {
				return err
			}
		}
	}
	if !bp.section("condition") {
		t := bp.peek()
		return fmt.Errorf("line %d: expected condition, found %s", t.line, t)
	}
	cond, err := bp.or()
	if err != nil {
		return err
	}
	if t := bp.peek(); t.kind != tEOF {
		return fmt.Errorf("line %d: unexpected %s in the condition", t.line, t)
	}
	bp.rule.cond = cond
	return nil
}

// usedMeta are the meta values that findings show or use; the others
// (author, hashes, references) would only take memory.
var usedMeta = map[string]bool{"description": true, "severity": true, "score": true}

var supportedModifiers = map[string]bool{"nocase": true, "wide": true, "ascii": true, "fullword": true, "private": true}

func (bp *bodyParser) stringDef() error {
	used := &bp.fp.out.used
	if err := bp.fp.out.late(); err != nil {
		return err
	}
	if err := add(&used.strings, 1, maxStrings, "strings"); err != nil {
		return err
	}
	idTok := bp.next()
	id := strings.Clone(idTok.text)
	if strings.HasSuffix(id, "*") {
		return fmt.Errorf("line %d: invalid string name %s", idTok.line, id)
	}
	if id == "$" {
		bp.anon++
		id = "$" + strconv.Itoa(bp.anon) + " (anonymous)"
	} else if _, dup := bp.patterns[id]; dup {
		return fmt.Errorf("line %d: duplicated string %s", idTok.line, id)
	}
	if err := bp.expect(tPunct, "="); err != nil {
		return err
	}
	val := bp.next()
	mods := map[string]bool{}
	for bp.peek().kind == tIdent && (supportedModifiers[bp.peek().text] || bp.peek().text == "xor" || strings.HasPrefix(bp.peek().text, "base64")) {
		m := bp.next().text
		if !supportedModifiers[m] {
			return unsupported("%s: modifier %s", id, m)
		}
		mods[m] = true
	}
	var p *pattern
	var err error
	switch val.kind {
	case tText:
		p, err = newTextPattern(id, val.text, mods)
	case tHex:
		p, err = newHexPattern(id, val.text, mods)
	case tRegex:
		p, err = newRegexPattern(id, val.text, val.flags, mods)
	default:
		return fmt.Errorf("line %d: invalid value of %s", val.line, id)
	}
	if err != nil {
		return err
	}
	if err := add(&used.hex, p.hexSize, maxTotalHex, "elements of hex strings"); err != nil {
		return err
	}
	if err := add(&used.regex, p.regexSize, maxTotalRegex, "instructions of regular expressions"); err != nil {
		return err
	}
	bp.patterns[id] = p
	bp.rule.patterns = append(bp.rule.patterns, p)
	return nil
}

// Conditions, from the lowest precedence: or, and, not, comparisons,
// bitwise operators, shifts, + and -, * \ and %, unary minus.

func (bp *bodyParser) or() (expr, error) {
	return bp.logic("or", bp.and)
}

func (bp *bodyParser) and() (expr, error) {
	return bp.logic("and", bp.not)
}

func (bp *bodyParser) logic(op string, sub func() (expr, error)) (expr, error) {
	l, err := sub()
	if err != nil {
		return nil, err
	}
	if !bp.peek().is(tIdent, op) {
		return l, nil
	}
	// A list and not a tree: lists of legitimate files are conditions with
	// thousands of "or".
	e := logicExpr{and: op == "and", xs: []expr{l}}
	for bp.peek().is(tIdent, op) {
		bp.next()
		x, err := sub()
		if err != nil {
			return nil, err
		}
		e.xs = append(e.xs, x)
	}
	return e, nil
}

func (bp *bodyParser) not() (expr, error) {
	// Every nested condition goes through here, every nested number
	// through unary.
	defer func() { bp.depth-- }()
	if err := bp.nest(); err != nil {
		return nil, err
	}
	if bp.peek().is(tIdent, "not") {
		bp.next()
		x, err := bp.not()
		if err != nil {
			return nil, err
		}
		return notExpr{x}, nil
	}
	return bp.comparison()
}

var stringOperators = map[string]bool{"contains": true, "icontains": true, "startswith": true, "istartswith": true,
	"endswith": true, "iendswith": true, "iequals": true, "matches": true}

func (bp *bodyParser) comparison() (expr, error) {
	l, err := bp.binary(0)
	if err != nil {
		return nil, err
	}
	t := bp.peek()
	if t.kind == tIdent && stringOperators[t.text] {
		return nil, unsupported("operator %s", t.text)
	}
	if t.kind == tPunct && (t.text == "<" || t.text == "<=" || t.text == ">" || t.text == ">=" || t.text == "==" || t.text == "!=") {
		bp.next()
		r, err := bp.binary(0)
		if err != nil {
			return nil, err
		}
		return binExpr{op: t.text, l: l, r: r}, nil
	}
	return l, nil
}

// binaryLevels are the arithmetic and bitwise operators, from the lowest
// precedence.
var binaryLevels = [][]string{{"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "\\", "%"}}

func (bp *bodyParser) binary(level int) (expr, error) {
	if level == len(binaryLevels) {
		return bp.unary()
	}
	l, err := bp.binary(level + 1)
	if err != nil {
		return nil, err
	}
	for {
		t := bp.peek()
		found := false
		for _, op := range binaryLevels[level] {
			found = found || t.is(tPunct, op)
		}
		if !found {
			return l, nil
		}
		bp.next()
		if bp.operators++; bp.operators > maxOperators {
			return nil, unsupported("condition with more than %d arithmetic operators", maxOperators)
		}
		r, err := bp.binary(level + 1)
		if err != nil {
			return nil, err
		}
		l = binExpr{op: t.text, l: l, r: r}
	}
}

func (bp *bodyParser) unary() (expr, error) {
	defer func() { bp.depth-- }()
	if err := bp.nest(); err != nil {
		return nil, err
	}
	if bp.peek().is(tPunct, "-") {
		bp.next()
		x, err := bp.unary()
		if err != nil {
			return nil, err
		}
		return negExpr{x}, nil
	}
	if bp.peek().is(tPunct, "~") {
		return nil, unsupported("operator ~")
	}
	return bp.primary()
}

var reads = map[string]readExpr{
	"uint8": {size: 1}, "uint16": {size: 2}, "uint32": {size: 4},
	"uint8be": {size: 1, be: true}, "uint16be": {size: 2, be: true}, "uint32be": {size: 4, be: true},
	"int8": {size: 1, signed: true}, "int16": {size: 2, signed: true}, "int32": {size: 4, signed: true},
	"int8be": {size: 1, signed: true, be: true}, "int16be": {size: 2, signed: true, be: true}, "int32be": {size: 4, signed: true, be: true},
}

func (bp *bodyParser) primary() (expr, error) {
	t := bp.next()
	switch t.kind {
	case tNumber:
		if bp.peek().is(tPunct, "%") && bp.peekAt(1).is(tIdent, "of") {
			return nil, unsupported("percentages in N%% of")
		}
		if bp.peek().is(tIdent, "of") {
			return bp.of(ofExpr{n: constExpr{value{n: t.num}}})
		}
		return constExpr{value{n: t.num}}, nil
	case tText:
		return nil, unsupported("text in conditions")
	case tFloat:
		return nil, unsupported("floating point numbers")
	case tString:
		p, err := bp.pattern(t)
		if err != nil {
			return nil, err
		}
		e := stringExpr{p: p}
		switch {
		case bp.peek().is(tIdent, "at"):
			bp.next()
			if e.at, err = bp.binary(0); err != nil {
				return nil, err
			}
		case bp.peek().is(tIdent, "in"):
			bp.next()
			if e.lo, e.hi, err = bp.rangeExpr(); err != nil {
				return nil, err
			}
		}
		return e, nil
	case tCount:
		p, err := bp.pattern(t)
		if err != nil {
			return nil, err
		}
		if bp.peek().is(tIdent, "in") {
			return nil, unsupported("#%s in (range)", t.text[1:])
		}
		return countExpr{p}, nil
	case tOffset, tLength:
		p, err := bp.pattern(t)
		if err != nil {
			return nil, err
		}
		e := offsetExpr{p: p, index: constExpr{value{n: 1}}, length: t.kind == tLength}
		if bp.peek().is(tPunct, "[") {
			bp.next()
			if e.index, err = bp.binary(0); err != nil {
				return nil, err
			}
			if err := bp.expect(tPunct, "]"); err != nil {
				return nil, err
			}
		}
		return e, nil
	case tPunct:
		if t.text == "(" {
			x, err := bp.or()
			if err != nil {
				return nil, err
			}
			if err := bp.expect(tPunct, ")"); err != nil {
				return nil, err
			}
			return x, nil
		}
	case tIdent:
		switch t.text {
		case "true", "false":
			return constExpr{boolValue(t.text == "true")}, nil
		case "filesize":
			return filesizeExpr{}, nil
		case "any":
			return bp.of(ofExpr{n: constExpr{value{n: 1}}})
		case "all":
			return bp.of(ofExpr{all: true})
		case "none":
			return bp.of(ofExpr{none: true})
		case "for":
			return nil, unsupported("for loops")
		case "entrypoint":
			return nil, unsupported("entrypoint")
		case "defined":
			return nil, unsupported("defined")
		}
		if t.text == "hash" && bp.peek().is(tPunct, ".") {
			return bp.hash()
		}
		if bp.peek().is(tPunct, ".") {
			return nil, unsupported("module %s", t.text)
		}
		if r, ok := reads[t.text]; ok {
			if err := bp.expect(tPunct, "("); err != nil {
				return nil, err
			}
			off, err := bp.binary(0)
			if err != nil {
				return nil, err
			}
			if err := bp.expect(tPunct, ")"); err != nil {
				return nil, err
			}
			r.off = off
			return r, nil
		}
		if keywords[t.text] {
			break
		}
		if r, ok := bp.fp.rules[t.text]; ok {
			if bp.rule.references = max(bp.rule.references, r.references+1); bp.rule.references > maxReferences {
				return nil, unsupported("more than %d rules that use one another", maxReferences)
			}
			return ruleExpr{r}, nil
		}
		if _, ok := bp.fp.skipped[t.text]; ok {
			// Without its reason: in a chain of rules each would repeat
			// all the ones before.
			return nil, unsupported("uses rule %s, not loaded", t.text)
		}
		return nil, fmt.Errorf("line %d: unknown identifier %s", t.line, t.text)
	}
	return nil, fmt.Errorf("line %d: unexpected %s in the condition", t.line, t)
}

func (bp *bodyParser) pattern(t token) (*pattern, error) {
	p, ok := bp.patterns[t.text]
	if !ok {
		return nil, fmt.Errorf("line %d: undefined string %s", t.line, t.text)
	}
	return p, nil
}

func (bp *bodyParser) rangeExpr() (expr, expr, error) {
	if err := bp.expect(tPunct, "("); err != nil {
		return nil, nil, err
	}
	lo, err := bp.binary(0)
	if err != nil {
		return nil, nil, err
	}
	if err := bp.expect(tPunct, ".."); err != nil {
		return nil, nil, err
	}
	hi, err := bp.binary(0)
	if err != nil {
		return nil, nil, err
	}
	if err := bp.expect(tPunct, ")"); err != nil {
		return nil, nil, err
	}
	return lo, hi, nil
}

// of reads "of them" or "of ($a, $b*)" after a quantifier.
func (bp *bodyParser) of(e ofExpr) (expr, error) {
	if err := bp.expect(tIdent, "of"); err != nil {
		return nil, err
	}
	if bp.peek().is(tIdent, "them") {
		bp.next()
		if err := add(&bp.fp.out.used.setWork, len(bp.rule.patterns), maxSetWork, "strings in sets"); err != nil {
			return nil, err
		}
		e.set = bp.rule.patterns
	} else {
		if err := bp.expect(tPunct, "("); err != nil {
			return nil, err
		}
		seen := map[*pattern]bool{}
		for {
			t := bp.next()
			if t.kind == tIdent {
				return nil, unsupported("sets of rules")
			}
			if t.kind != tString {
				return nil, fmt.Errorf("line %d: expected a string in the set, found %s", t.line, t)
			}
			if err := add(&bp.fp.out.used.setWork, len(bp.rule.patterns), maxSetWork, "strings in sets"); err != nil {
				return nil, err
			}
			n := 0
			for _, p := range bp.rule.patterns {
				var in bool
				if prefix, ok := strings.CutSuffix(t.text, "*"); ok {
					// $* takes the anonymous strings too, $a* only named ones.
					in = strings.HasPrefix(p.id, prefix) && (prefix == "$" || !strings.HasSuffix(p.id, " (anonymous)"))
				} else {
					in = p.id == t.text
				}
				if in {
					n++
					if !seen[p] {
						seen[p] = true
						e.set = append(e.set, p)
					}
				}
			}
			if n == 0 {
				return nil, fmt.Errorf("line %d: %s matches no string", t.line, t.text)
			}
			if bp.peek().is(tPunct, ",") {
				bp.next()
				continue
			}
			if err := bp.expect(tPunct, ")"); err != nil {
				return nil, err
			}
			break
		}
	}
	if len(e.set) == 0 {
		return nil, fmt.Errorf("the rule has no strings")
	}
	if bp.peek().is(tIdent, "at") || bp.peek().is(tIdent, "in") {
		return nil, unsupported("of ... %s", bp.peek().text)
	}
	return e, nil
}

// hash reads hash.md5|sha1|sha256(offset, size) == "hex digest", the only
// use of the hash module in rules for web malware (lists of legitimate
// files).
func (bp *bodyParser) hash() (expr, error) {
	bp.next() // "."
	fn := bp.next()
	if _, ok := hashFuncs[fn.text]; !ok {
		return nil, unsupported("hash.%s", fn.text)
	}
	e := hashExpr{algo: fn.text}
	var err error
	if err = bp.expect(tPunct, "("); err != nil {
		return nil, err
	}
	if e.off, err = bp.binary(0); err != nil {
		return nil, err
	}
	if err = bp.expect(tPunct, ","); err != nil {
		return nil, err
	}
	if e.size, err = bp.binary(0); err != nil {
		return nil, err
	}
	if err = bp.expect(tPunct, ")"); err != nil {
		return nil, err
	}
	op := bp.peek()
	if !op.is(tPunct, "==") && !op.is(tPunct, "!=") || bp.peekAt(1).kind != tText {
		return nil, unsupported("hash.%s not compared with == or != to a digest", fn.text)
	}
	bp.pos += 2
	e.want, e.differs = strings.ToLower(bp.toks[bp.pos-1].text), op.text == "!="
	return e, nil
}

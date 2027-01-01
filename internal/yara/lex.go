// Package yara reads YARA rules and matches them on files, in pure Go, so
// that the binary stays static.
//
// It implements the subset of YARA that rules for PHP and JavaScript
// malware use: text strings (nocase, wide, ascii, fullword, private), hex
// strings (wildcards, jumps, alternatives), regular expressions, boolean
// conditions, string counts and offsets, "N of" sets, filesize and
// references to other rules. A rule that needs anything else (modules,
// loops, the xor and base64 modifiers, regular expressions that RE2 cannot
// run) is not loaded and is listed in Rules.Skipped with the reason:
// nothing is skipped silently.
package yara

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type tokenKind int

const (
	tEOF    tokenKind = iota
	tIdent            // rule, and, filesize, rule names...
	tString           // $a, $a*, $ (anonymous), $* (in sets)
	tCount            // #a
	tOffset           // @a
	tLength           // !a
	tNumber           // 10, 0x1f, 2KB
	tText             // "..." (decoded)
	tRegex            // /.../is
	tHex              // { 4d 5a ?? }
	tPunct            // { } ( ) [ ] : = , .. < <= > >= == != + - * % \
	tFloat            // 1.5 (only to say that it is not supported)
)

type token struct {
	kind tokenKind
	text string // identifier, punctuation, decoded text, regex or hex body
	num  int64
	// flags of a regular expression ("i", "s").
	flags string
	line  int
}

func (t token) String() string {
	switch t.kind {
	case tEOF:
		return "end of file"
	case tText:
		return strconv.Quote(t.text)
	case tRegex:
		return "/" + t.text + "/"
	case tHex:
		return "hex string"
	case tNumber:
		return strconv.FormatInt(t.num, 10)
	}
	return strconv.Quote(t.text)
}

func (t token) is(kind tokenKind, text string) bool { return t.kind == kind && t.text == text }

type lexer struct {
	src  string
	pos  int
	line int
	prev token
}

func newLexer(src string) *lexer { return &lexer{src: src, line: 1} }

// scan returns the next token of a rule file, tEOF at its end. Tokens are
// read as they are needed: those of a whole rule set would take more memory
// than its rules. Hex strings and regular expressions are recognised by
// what precedes them: "=" (a string definition) or "matches".
func (l *lexer) scan() (token, error) {
	if err := l.skipSpace(); err != nil {
		return token{}, err
	}
	if l.pos >= len(l.src) {
		return token{kind: tEOF, line: l.line}, nil
	}
	line := l.line
	t, err := l.next()
	if err != nil {
		return token{}, fmt.Errorf("line %d: %w", line, err)
	}
	t.line = line
	l.prev = t
	return t, nil
}

func (l *lexer) skipSpace() error {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			l.pos++
		case strings.HasPrefix(l.src[l.pos:], "//"):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				return fmt.Errorf("line %d: unterminated comment", l.line)
			}
			l.line += strings.Count(l.src[l.pos:l.pos+2+end], "\n")
			l.pos += 2 + end + 2
		default:
			return nil
		}
	}
	return nil
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func (l *lexer) ident() string {
	start := l.pos
	for l.pos < len(l.src) && isIdentByte(l.src[l.pos]) {
		l.pos++
	}
	return l.src[start:l.pos]
}

func (l *lexer) next() (token, error) {
	c := l.src[l.pos]
	afterEquals := l.prev.is(tPunct, "=")
	switch {
	case c == '{' && afterEquals:
		return l.hex()
	case c == '/' && (afterEquals || l.prev.is(tIdent, "matches")):
		return l.regex()
	case c == '"':
		return l.text()
	case c == '$':
		l.pos++
		name := l.ident()
		if l.pos < len(l.src) && l.src[l.pos] == '*' {
			l.pos++
			name += "*"
		}
		return token{kind: tString, text: "$" + name}, nil
	case c == '#' || c == '@' || (c == '!' && l.pos+1 < len(l.src) && isIdentByte(l.src[l.pos+1])):
		l.pos++
		name := l.ident()
		if name == "" {
			return token{}, fmt.Errorf("%q without a string name", c)
		}
		kind := map[byte]tokenKind{'#': tCount, '@': tOffset, '!': tLength}[c]
		return token{kind: kind, text: "$" + name}, nil
	case c >= '0' && c <= '9':
		return l.number()
	case isIdentByte(c):
		return token{kind: tIdent, text: l.ident()}, nil
	}
	for _, p := range []string{"..", "<=", ">=", "==", "!=", "<<", ">>"} {
		if strings.HasPrefix(l.src[l.pos:], p) {
			l.pos += len(p)
			return token{kind: tPunct, text: p}, nil
		}
	}
	if strings.IndexByte("{}()[]:=,<>+-*%\\&|^~.", c) >= 0 {
		l.pos++
		return token{kind: tPunct, text: string(c)}, nil
	}
	return token{}, fmt.Errorf("unexpected character %q", c)
}

func (l *lexer) number() (token, error) {
	start := l.pos
	base := 10
	if strings.HasPrefix(l.src[l.pos:], "0x") || strings.HasPrefix(l.src[l.pos:], "0X") {
		base = 16
		l.pos += 2
		start = l.pos
	} else if strings.HasPrefix(l.src[l.pos:], "0o") {
		base = 8
		l.pos += 2
		start = l.pos
	}
	for l.pos < len(l.src) && isIdentByte(l.src[l.pos]) {
		l.pos++
	}
	digits := l.src[start:l.pos]
	mult := int64(1)
	if base == 10 {
		switch {
		case strings.HasSuffix(digits, "KB"):
			mult, digits = 1024, strings.TrimSuffix(digits, "KB")
		case strings.HasSuffix(digits, "MB"):
			mult, digits = 1024*1024, strings.TrimSuffix(digits, "MB")
		}
	}
	n, err := strconv.ParseInt(digits, base, 64)
	if err != nil || n > math.MaxInt64/mult {
		return token{}, fmt.Errorf("invalid number %q", l.src[start:l.pos])
	}
	if base == 10 && mult == 1 && l.pos+1 < len(l.src) && l.src[l.pos] == '.' && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' {
		l.pos++
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
		return token{kind: tFloat, text: l.src[start:l.pos]}, nil
	}
	return token{kind: tNumber, num: n * mult, text: l.src[start:l.pos]}, nil
}

// text reads a quoted string and decodes its escapes.
func (l *lexer) text() (token, error) {
	var b strings.Builder
	l.pos++ // opening quote
	for {
		if l.pos >= len(l.src) || l.src[l.pos] == '\n' {
			return token{}, fmt.Errorf("unterminated string")
		}
		c := l.src[l.pos]
		l.pos++
		switch c {
		case '"':
			return token{kind: tText, text: b.String()}, nil
		case '\\':
			if l.pos >= len(l.src) {
				return token{}, fmt.Errorf("unterminated string")
			}
			e := l.src[l.pos]
			l.pos++
			switch e {
			case '"', '\\':
				b.WriteByte(e)
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'x':
				if l.pos+2 > len(l.src) {
					return token{}, fmt.Errorf("invalid \\x escape")
				}
				v, err := strconv.ParseUint(l.src[l.pos:l.pos+2], 16, 8)
				if err != nil {
					return token{}, fmt.Errorf("invalid \\x escape")
				}
				b.WriteByte(byte(v))
				l.pos += 2
			default:
				return token{}, fmt.Errorf("unknown escape \\%c", e)
			}
		default:
			b.WriteByte(c)
		}
	}
}

// regex reads /pattern/flags. The pattern is kept as written: escapes are
// the regular expression's.
func (l *lexer) regex() (token, error) {
	l.pos++
	start := l.pos
	for {
		if l.pos >= len(l.src) || l.src[l.pos] == '\n' {
			return token{}, fmt.Errorf("unterminated regular expression")
		}
		c := l.src[l.pos]
		if c == '\\' {
			l.pos += 2
			continue
		}
		if c == '/' {
			break
		}
		l.pos++
	}
	pattern := l.src[start:l.pos]
	l.pos++
	fstart := l.pos
	for l.pos < len(l.src) && (l.src[l.pos] == 'i' || l.src[l.pos] == 's') {
		l.pos++
	}
	if pattern == "" {
		return token{}, fmt.Errorf("empty regular expression")
	}
	return token{kind: tRegex, text: pattern, flags: l.src[fstart:l.pos]}, nil
}

// hex reads { ... } without its comments.
func (l *lexer) hex() (token, error) {
	l.pos++
	var b strings.Builder
	for {
		if l.pos >= len(l.src) {
			return token{}, fmt.Errorf("unterminated hex string")
		}
		c := l.src[l.pos]
		switch {
		case c == '}':
			l.pos++
			return token{kind: tHex, text: b.String()}, nil
		case strings.HasPrefix(l.src[l.pos:], "//"):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				return token{}, fmt.Errorf("unterminated comment")
			}
			l.line += strings.Count(l.src[l.pos:l.pos+2+end], "\n")
			l.pos += 2 + end + 2
			b.WriteByte(' ')
		default:
			if c == '\n' {
				l.line++
			}
			b.WriteByte(c)
			l.pos++
		}
	}
}

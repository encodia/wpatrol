package yara

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"sort"
)

// value is the result of an expression. As in YARA, an undefined value
// (the offset of a match that does not exist, a read past the end of the
// file) makes comparisons and the whole condition false.
type value struct {
	undef bool
	n     int64
}

var undefined = value{undef: true}

func boolValue(b bool) value {
	if b {
		return value{n: 1}
	}
	return value{}
}

func (v value) truthy() bool { return !v.undef && v.n != 0 }

type expr interface {
	eval(s *scan) value
}

type constExpr struct{ v value }

func (e constExpr) eval(*scan) value { return e.v }

type filesizeExpr struct{}

func (filesizeExpr) eval(s *scan) value { return value{n: s.Size} }

type notExpr struct{ x expr }

func (e notExpr) eval(s *scan) value {
	v := e.x.eval(s)
	if v.undef {
		return undefined
	}
	return boolValue(v.n == 0)
}

// logicExpr is "a and b and ..." or "a or b or ...".
type logicExpr struct {
	and bool
	xs  []expr
}

func (e logicExpr) eval(s *scan) value {
	for _, x := range e.xs {
		s.tick()
		if x.eval(s).truthy() != e.and {
			return boolValue(!e.and)
		}
	}
	return boolValue(e.and)
}

type binExpr struct {
	op   string
	l, r expr
}

func (e binExpr) eval(s *scan) value {
	l, r := e.l.eval(s), e.r.eval(s)
	if l.undef || r.undef {
		if e.op == "==" || e.op == "!=" || e.op == "<" || e.op == "<=" || e.op == ">" || e.op == ">=" {
			return value{}
		}
		return undefined
	}
	switch e.op {
	case "==":
		return boolValue(l.n == r.n)
	case "!=":
		return boolValue(l.n != r.n)
	case "<":
		return boolValue(l.n < r.n)
	case "<=":
		return boolValue(l.n <= r.n)
	case ">":
		return boolValue(l.n > r.n)
	case ">=":
		return boolValue(l.n >= r.n)
	case "+":
		return value{n: l.n + r.n}
	case "-":
		return value{n: l.n - r.n}
	case "*":
		return value{n: l.n * r.n}
	case "\\":
		if r.n == 0 {
			return undefined
		}
		return value{n: l.n / r.n}
	case "%":
		if r.n == 0 {
			return undefined
		}
		return value{n: l.n % r.n}
	case "&":
		return value{n: l.n & r.n}
	case "|":
		return value{n: l.n | r.n}
	case "^":
		return value{n: l.n ^ r.n}
	case "<<":
		if r.n < 0 || r.n > 63 {
			return value{}
		}
		return value{n: l.n << r.n}
	case ">>":
		if r.n < 0 || r.n > 63 {
			return value{}
		}
		return value{n: l.n >> r.n}
	}
	return undefined
}

type negExpr struct{ x expr }

func (e negExpr) eval(s *scan) value {
	v := e.x.eval(s)
	if v.undef {
		return v
	}
	return value{n: -v.n}
}

// stringExpr is $a, "$a at N" or "$a in (N..M)".
type stringExpr struct {
	p      *pattern
	at     expr
	lo, hi expr
}

func (e stringExpr) eval(s *scan) value {
	if e.at == nil && e.lo == nil {
		return boolValue(s.exists(e.p))
	}
	ms := s.find(e.p)
	switch {
	case e.at != nil:
		at := e.at.eval(s)
		if at.undef {
			return value{}
		}
		return boolValue(s.anyIn(ms, at.n, at.n))
	case e.lo != nil:
		lo, hi := e.lo.eval(s), e.hi.eval(s)
		if lo.undef || hi.undef {
			return value{}
		}
		return boolValue(s.anyIn(ms, lo.n, hi.n))
	}
	return value{}
}

// anyIn reports whether a match begins between two offsets of the file.
// Matches are in order, and so are their offsets.
func (s *scan) anyIn(ms []match, lo, hi int64) bool {
	i := sort.Search(len(ms), func(i int) bool { return s.offset(int(ms[i].off)) >= lo })
	return i < len(ms) && s.offset(int(ms[i].off)) <= hi
}

type countExpr struct{ p *pattern }

func (e countExpr) eval(s *scan) value { return value{n: int64(len(s.find(e.p)))} }

// offsetExpr is @a[i] (offset) or !a[i] (length) of the i-th match.
type offsetExpr struct {
	p      *pattern
	index  expr
	length bool
}

func (e offsetExpr) eval(s *scan) value {
	i := e.index.eval(s)
	ms := s.find(e.p)
	if i.undef || i.n < 1 || i.n > int64(len(ms)) {
		return undefined
	}
	m := ms[i.n-1]
	if e.length {
		return value{n: int64(m.length)}
	}
	return value{n: s.offset(int(m.off))}
}

// ofExpr is "any of them", "2 of ($a*)", "all of ($a, $b)", "none of them".
type ofExpr struct {
	// quantifier: n, or all (-1) or none (-2).
	n   expr
	all bool
	// none: no string may match.
	none bool
	set  []*pattern
}

func (e ofExpr) eval(s *scan) value {
	need := int64(len(e.set))
	switch {
	case e.none:
		need = 0
	case !e.all:
		v := e.n.eval(s)
		if v.undef {
			return value{}
		}
		need = v.n
	}
	found := int64(0)
	for i, p := range e.set {
		s.tick()
		if s.exists(p) {
			found++
			if e.none {
				return value{}
			}
		}
		if !e.none && found >= need {
			return value{n: 1}
		}
		// Not enough strings left to reach need.
		if !e.none && found+int64(len(e.set)-i-1) < need {
			return value{}
		}
	}
	if e.none {
		return value{n: 1}
	}
	return boolValue(found >= need)
}

// readExpr is uint8(off), int16be(off) and the like.
type readExpr struct {
	off    expr
	size   int
	signed bool
	be     bool
}

func (e readExpr) eval(s *scan) value {
	o := e.off.eval(s)
	if o.undef {
		return undefined
	}
	b, ok := s.bytesAt(o.n, int64(e.size))
	if !ok {
		return undefined
	}
	var u uint64
	switch e.size {
	case 1:
		u = uint64(b[0])
	case 2:
		if e.be {
			u = uint64(binary.BigEndian.Uint16(b))
		} else {
			u = uint64(binary.LittleEndian.Uint16(b))
		}
	case 4:
		if e.be {
			u = uint64(binary.BigEndian.Uint32(b))
		} else {
			u = uint64(binary.LittleEndian.Uint32(b))
		}
	}
	if e.signed {
		switch e.size {
		case 1:
			return value{n: int64(int8(u))}
		case 2:
			return value{n: int64(int16(u))}
		case 4:
			return value{n: int64(int32(u))}
		}
	}
	return value{n: int64(u)}
}

type ruleExpr struct{ r *Rule }

func (e ruleExpr) eval(s *scan) value { return boolValue(s.condition(e.r)) }

var hashFuncs = map[string]func() hash.Hash{"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New}

// hashExpr compares the digest of part of the file with a value. A range
// outside the data read (see File) is undefined, so the comparison is
// false.
type hashExpr struct {
	algo      string
	off, size expr
	want      string
	differs   bool
}

func (e hashExpr) eval(s *scan) value {
	off, size := e.off.eval(s), e.size.eval(s)
	if off.undef || size.undef {
		return value{}
	}
	data, ok := s.bytesAt(off.n, size.n)
	if !ok {
		return value{}
	}
	key := fmt.Sprintf("%s %d %d", e.algo, off.n, size.n)
	sum, ok := s.hashes[key]
	if !ok {
		s.check()
		h := hashFuncs[e.algo]()
		h.Write(data)
		sum = hex.EncodeToString(h.Sum(nil))
		if s.hashes == nil {
			s.hashes = map[string]string{}
		}
		s.hashes[key] = sum
	}
	return boolValue((sum == e.want) != e.differs)
}

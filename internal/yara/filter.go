package yara

import (
	"bytes"
	"encoding/binary"
)

// Atoms: as in YARA, every string that has a literal part of at least
// atomLen bytes is searched only in the files where a chosen piece of it
// (up to maxAtomLen bytes) appears, and one pass over the file finds the
// atoms of every rule. Atoms are indexed by their first 4 bytes.
const (
	atomLen    = 4
	maxAtomLen = 8
)

// filterBits sizes the bitmap in front of the atom map (2 MB).
const filterBits = 1 << 24

// atomFilter finds, in one pass over the lower-cased file, which strings
// may match, and where the text strings may start.
type atomFilter struct {
	bits  []uint64
	atoms map[uint32][]atomEntry
	// n is the number of strings; unfiltered ones have no atom and are
	// always searched.
	n int
}

type atomEntry struct {
	atom []byte
	id   int
	// variant is the form of a text string the atom belongs to and off
	// its offset there (-1 for other strings).
	variant, off int
}

// maxStarts bounds the candidate starts recorded for a form of a text
// string, maxAllStarts those of all the strings; beyond them strings are
// searched in the whole file.
const (
	maxStarts    = 1 << 16
	maxAllStarts = 1 << 20
)

// candidates is what the filter found in a file.
type candidates struct {
	may []bool
	// starts of the forms of text strings (key: textKey), in order;
	// overflow marks forms with too many to record.
	starts   map[int][]int32
	overflow map[int]bool
}

func textKey(id, variant int) int { return id<<1 | variant }

func atomHash(w uint32) uint32 { return (w * 2654435761) >> (32 - 24) }

// index numbers the strings of every rule and builds the filter.
func (rs *Rules) index() {
	f := &atomFilter{bits: make([]uint64, filterBits/64), atoms: map[uint32][]atomEntry{}}
	seen := map[[16]byte]*pattern{}
	for i, r := range rs.rules {
		r.idx = i
		for _, p := range r.patterns {
			// The same string in many rules is searched, and its matches
			// are kept, only once.
			if q := seen[p.key]; q != nil {
				id := p.id
				*p = *q
				p.id = id
				continue
			}
			seen[p.key] = p
			p.idx = f.n
			f.n++
			atoms := p.atoms()
			p.filtered = atoms != nil
			for _, a := range atoms {
				a.id = p.idx
				w := binary.LittleEndian.Uint32(a.atom)
				h := atomHash(w)
				f.bits[h/64] |= 1 << (h % 64)
				f.atoms[w] = append(f.atoms[w], a)
			}
		}
	}
	rs.filter = f
	rs.order = make([]int, len(rs.rules))
	for i := range rs.order {
		rs.order[i] = i
	}
}

// find looks for every atom in lower.
func (f *atomFilter) find(lower []byte, clk *clock) *candidates {
	recorded := 0
	c := &candidates{may: make([]bool, f.n), starts: map[int][]int32{}, overflow: map[int]bool{}}
	for i := 0; i+atomLen <= len(lower); i++ {
		if i%4096 == 0 {
			clk.check()
		}
		w := binary.LittleEndian.Uint32(lower[i:])
		h := atomHash(w)
		if f.bits[h/64]&(1<<(h%64)) == 0 {
			continue
		}
		for _, e := range f.atoms[w] {
			clk.tick()
			if e.variant < 0 && c.may[e.id] {
				continue
			}
			if len(e.atom) > len(lower)-i || !bytes.Equal(lower[i+atomLen:i+len(e.atom)], e.atom[atomLen:]) {
				continue
			}
			c.may[e.id] = true
			if e.variant < 0 || i < e.off {
				continue
			}
			k := textKey(e.id, e.variant)
			if c.overflow[k] {
				continue
			}
			if len(c.starts[k]) == maxStarts || recorded == maxAllStarts {
				c.overflow[k] = true
				delete(c.starts, k)
				continue
			}
			recorded++
			c.starts[k] = append(c.starts[k], int32(i-e.off))
		}
	}
	return c
}

// atoms returns one atom (lower-cased) for each form of the string: every
// match contains one of them. It returns nil when some form has no literal
// part long enough.
func (p *pattern) atoms() []atomEntry {
	var out []atomEntry
	add := func(lit []byte, variant int) bool {
		a, off := bestAtom(lit)
		if a == nil {
			return false
		}
		if variant < 0 {
			off = -1
		}
		out = append(out, atomEntry{atom: a, variant: variant, off: off})
		return true
	}
	switch p.kind {
	case pText:
		for v, lit := range p.variants {
			if !add(lit, v) {
				return nil
			}
		}
	case pHex:
		if !add(p.hexLiteral(), -1) {
			return nil
		}
	case pRegex:
		for _, v := range p.regexes {
			if v.lits == nil {
				return nil
			}
			for _, lit := range v.lits {
				if !add(lit, -1) {
					return nil
				}
			}
		}
	}
	return out
}

// hexLiteral is the longest run of fixed bytes outside alternatives.
func (p *pattern) hexLiteral() []byte {
	var best []byte
	for _, t := range p.hex {
		if len(t.lit) > len(best) {
			best = t.lit
		}
	}
	return best
}

// commonBytes make poor atoms: they are everywhere in text and binaries.
var commonBytes = [256]bool{0x00: true, 0xff: true, ' ': true, '\t': true, '\n': true, '\r': true}

// bestAtom chooses, and returns with its offset, the piece of lit most likely to be rare: its first 4
// bytes have many distinct bytes and few common ones, and it is as long as
// possible.
func bestAtom(lit []byte) ([]byte, int) {
	if len(lit) < atomLen {
		return nil, 0
	}
	lower := asciiLower(lit)
	best, bestScore := 0, -1
	for i := 0; i+atomLen <= len(lower); i++ {
		w := lower[i : i+atomLen]
		score := 0
		for j, c := range w {
			if commonBytes[c] {
				continue
			}
			score += 2
			if bytes.IndexByte(w[:j], c) < 0 {
				score++
			}
		}
		if score > bestScore {
			best, bestScore = i, score
		}
	}
	// A copy, not to keep the whole string in memory.
	return bytes.Clone(lower[best:min(best+maxAtomLen, len(lower))]), best
}

package yara

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAgainstYARA compares this package with the original on random strings
// and files: every offset of text and hex strings, and whether regular
// expressions match (YARA counts overlapping matches, this package does
// not). It needs the yara command; the weekly fuzz workflow installs it.
func TestAgainstYARA(t *testing.T) {
	yara, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("yara is not installed")
	}
	const rounds, files = 40, 60
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewPCG(seed, 0))
	pick := func(from ...string) string { return from[rnd.IntN(len(from))] }
	several := func(lo, hi int, f func() string) string {
		var b strings.Builder
		for range lo + rnd.IntN(hi-lo+1) {
			b.WriteString(f())
		}
		return b.String()
	}
	hexByte := func() string { return pick("61 ", "62 ", "41 ", "C3 ", "A9 ", "20 ", "?? ", "6? ", "?1 ", "~61 ") }
	plain := func() string { return pick("61 ", "62 ", "41 ", "C3 ") }
	compared := 0
	for range rounds {
		dir := t.TempDir()
		src, kinds := "", []string{}
		for i := range 30 {
			var str, kind string
			switch rnd.IntN(3) {
			case 0:
				kind = "text"
				str = `"` + several(1, 6, func() string { return pick("a", "b", "A", " ", `\xc3`, `\xa9`) }) + `"` +
					pick("", " nocase", " fullword", " wide", " wide ascii nocase", " nocase fullword")
			case 1:
				kind = "hex"
				str = "{ " + plain() + several(0, 3, hexByte) + several(0, 3, func() string {
					return pick("[0-3] ", "[1-9] ", "[2] ", "( 61 | 62 41 ) ", "( 61 62 | 61 | ?? 41 ) ", "[0-40] ") + several(1, 2, hexByte)
				}) + plain() + "}"
			case 2:
				kind = "regex"
				str = "/" + several(2, 5, func() string {
					return pick("a", "b", "A", ".", "[^a]", `\W`, `\w`, "[a-b]", "(a|bA)", " ", `\xc3`, `[^\x00-\x7f]`, `[\xa0-\xc4]`, `\xe3`) + pick("", "", "", "+", "{1,3}", "{2}")
				}) + "/" + pick("", "i", "s", " nocase")
			}
			kinds = append(kinds, kind)
			src += fmt.Sprintf("rule r%d { strings: $a = %s condition: $a }\n", i, str)
		}
		rs := mustParse(t, src)
		rules := filepath.Join(dir, "rules.yar")
		if err := os.WriteFile(rules, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		data := filepath.Join(dir, "data")
		if err := os.Mkdir(data, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range files {
			content := several(1, 80, func() string { return pick("a", "b", "A", " ", "é", "\xc3", "\xe3", "a\x00", "b\x00", "\n") })
			if err := os.WriteFile(filepath.Join(data, fmt.Sprint(i)), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command(yara, "-w", "-s", "-p", "1", rules, data).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, out, src)
		}
		// "rule file", then "0xoffset:$a: content" for each match.
		want := map[string][]string{}
		key := ""
		for _, line := range strings.Split(string(out), "\n") {
			if off, _, ok := strings.Cut(line, ":$a:"); ok {
				want[key] = append(want[key], off)
			} else if rule, file, ok := strings.Cut(line, " "); ok {
				key = rule + " " + filepath.Base(file)
			}
		}
		for i := range files {
			content, err := os.ReadFile(filepath.Join(data, fmt.Sprint(i)))
			if err != nil {
				t.Fatal(err)
			}
			for j, r := range rs.rules {
				s := &scan{File: File{Data: content, Size: int64(len(content))}, clock: clock{ctx: context.Background(), deadline: time.Now().Add(time.Minute)},
					matches: map[int][]match{}, exist: make([]answer, rs.filter.n)}
				s.cand = rs.filter.find(s.lowered(), &s.clock)
				var got []string
				for _, m := range s.find(r.patterns[0]) {
					got = append(got, fmt.Sprintf("0x%x", m.off))
				}
				w := want[fmt.Sprintf("%s %d", r.Name, i)]
				compared++
				if same := strings.Join(got, " ") == strings.Join(w, " "); !same && (kinds[j] != "regex" || (len(got) > 0) != (len(w) > 0)) {
					t.Errorf("%s\non %q: %v, yara %v", strings.Split(src, "\n")[j], content, got, w)
				}
			}
			if t.Failed() {
				return
			}
		}
	}
	t.Logf("%d comparisons", compared)
}

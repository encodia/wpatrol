//go:build unix

package yara

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Rule sets are written by others and updated by themselves: whatever they
// hold, the worst is an error or a rule that is skipped.

func TestHugeNumbers(t *testing.T) {
	for _, cond := range []string{
		`uint16(9223372036854775807) == 0`,
		`uint32(0x7fffffffffffffff) == 0`,
		`uint8(-1) == 0`,
		`hash.md5(9223372036854775800, 100) != "x"`,
		`hash.md5(1, 9223372036854775807) != "x"`,
		`hash.md5(0, -1) != "x"`,
		`@a[9223372036854775807] == 0`,
		`$a at 9223372036854775807`,
		`(-9223372036854775807 - 1) \\ -1 == 1`,
		`$h1`, `$h2`, `$h3`,
	} {
		cond = strings.ReplaceAll(cond, `\\`, `\`)
		rs := mustParse(t, `import "hash" rule r { strings: $a = "hello"
			$h1 = { 68 65 [9223372036854775807] 6f }
			$h2 = { 68 65 [9223372036854775806-9223372036854775807] 6f }
			$h3 = { 68 65 [9223372036854775807-] 6f }
			condition: (`+cond+`) and ($a or any of them) }`)
		if got := matched(rs, "hello hello"); got != "" {
			t.Errorf("%s: %s", cond, got)
		}
	}
	// A bounded jump larger than the file still matches.
	rs := mustParse(t, `rule r { strings: $h = { 68 65 [1-9223372036854775807] 6f } condition: $h }`)
	if matched(rs, "hello") != "r" {
		t.Error("large upper bound of a jump")
	}
	if _, err := Parse("x.yar", []byte(`rule r { condition: filesize < 9223372036854775807MB }`)); err == nil {
		t.Error("a number that overflows with its unit is accepted")
	}
}

func TestDeepNesting(t *testing.T) {
	const n = 1 << 20
	rep := strings.Repeat
	for name, c := range map[string]struct{ strs, cond, reason string }{
		"parentheses": {"", rep("(", n) + "true" + rep(")", n), "too long"},
		"not":         {"", rep("not ", n/2) + "true", "nested"},
		"minus":       {"", rep("- ", n/2) + "1 == 1", "nested"},
		"parentheses within the length of a rule": {"", rep("(", n/4) + "true" + rep(")", n/4), "nested"},
		"indexes":   {`$a = "a"`, rep("@a[", n/4) + "1" + rep("]", n/4) + " > 0", "nested"},
		"reads":     {"", rep("uint8(", n/4) + "1" + rep(")", n/4) + " > 0", "nested"},
		"operators": {"", "1" + rep("+1", n/4) + " > 0", "operators"},
		"hex":       {"$a = { 41 " + rep("[0-1] 41 ", 20000) + "}", "$a", "hex string with more than"},
	} {
		strs := c.strs
		if strs != "" {
			strs = "strings: " + strs
		}
		rs, err := Parse("x.yar", []byte("rule r { "+strs+" condition: "+c.cond+" }"))
		if err != nil {
			if !strings.Contains(err.Error(), c.reason) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if rs.Len() != 0 || len(rs.Skipped) != 1 || !strings.Contains(rs.Skipped[0].Reason, c.reason) {
			t.Errorf("%s: loaded %d, skipped %.200v", name, rs.Len(), rs.Skipped)
		}
	}

	// Long lists are not nested: whitelists have thousands of hashes.
	rs := mustParse(t, "rule r { condition: false"+rep(" or false", 100000)+" or filesize == 1 }")
	if matched(rs, "a") != "r" || matched(rs, "ab") != "" {
		t.Error("long or")
	}
}

func TestReferenceChains(t *testing.T) {
	src := "private rule r0 { condition: true }\n"
	prev := "r0"
	for i := 1; i <= maxReferences+1; i++ {
		name := "r" + strings.Repeat("x", i)
		src += "private rule " + name + " { condition: " + prev + " }\n"
		prev = name
	}
	rs, err := Parse("x.yar", []byte(src))
	if err != nil || len(rs.Skipped) != 1 || !strings.Contains(rs.Skipped[0].Reason, "use one another") {
		t.Errorf("%v %v", err, rs.Skipped)
	}
}

// A global rule that uses another rule of its file does not turn it off.
func TestGlobalRuleWithReference(t *testing.T) {
	rs := mustParse(t, `private rule small { condition: filesize < 10 }
		global private rule g { condition: small }
		rule a { strings: $a = "evil" condition: $a }`)
	if matched(rs, "evil") != "a" || matched(rs, "evil            ") != "" {
		t.Error("global rule not applied")
	}
}

// Hex strings without a run of bytes at a fixed place.
func TestHexFirstBytes(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $h = { ( 41 42 | ?3 44 | ~FF 45 [1-2] 46 ) ( 47 | 48 ) } condition: $h }`)
	for data, want := range map[string]string{"-ABG": "r", "-CDH": "r", "-sDG": "r", "-xE-FG": "r", "-\xffE-FG": "", "-ABI": "", "-BDG": ""} {
		if got := matched(rs, data); got != want {
			t.Errorf("%q: %q, want %q", data, got, want)
		}
	}
}

// A hex string that begins with a wildcard is looked for up to the end of
// the largest files read.
func TestHexWildcardStart(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $h = { ?? ?1 42 43 ?? } condition: $h and !h[1] == 5 }`)
	pad := strings.Repeat("-", 2<<20)
	if matched(rs, pad+"xABC.") != "r" || matched(rs, pad+"xABC") != "" {
		t.Error("match at the end")
	}
	// The longest run of bytes is searched first: the start is still that
	// of the whole string, and every start is found.
	rs = mustParse(t, `rule r { strings: $h = { 41 ?? 42 43 44 [0-2] 45 } condition: #h == 2 and @h[1] == 1 and @h[2] == 6 }`)
	if matched(rs, ".A-BCDA-BCDE") != "" || matched(rs, ".A-BCEA-BCDE") != "" || matched(rs, ".A-BCDEA-BCD..E") != "" || matched(rs, ".A-BCDA-BCDEBCDE") != "" {
		t.Error("unexpected starts")
	}
	rs = mustParse(t, `rule r { strings: $h = { 41 ?? 42 43 44 [0-2] 45 } condition: #h == 2 and @h[1] == 1 and @h[2] == 7 }`)
	if matched(rs, ".A-BCDEA-BCD..E") != "r" {
		t.Error("starts not found")
	}
}

type panicExpr struct{}

func (panicExpr) eval(*scan) value { panic("bug") }

func TestMatchRecovers(t *testing.T) {
	rs := mustParse(t, `rule broken { condition: true }`)
	rs.rules[0].cond = panicExpr{}
	if i, err := rs.Match(File{Data: []byte("x"), Size: 1}); i != -1 || err == nil || !strings.Contains(err.Error(), "rule broken: bug") {
		t.Errorf("%d %v", i, err)
	}
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestOnlyRuleFilesAreRead(t *testing.T) {
	const ok = `rule ok { condition: true }`
	dir := writeFiles(t, map[string]string{
		"shadow":             "root-secret:x",
		"other/rules.yar":    "secret_rules:x",
		"abs/a.yar":          `include "DIR/shadow"`,
		"rel/a.yar":          `include "../shadow"`,
		"outside/a.yar":      `include "../other/rules.yar"`,
		"ext/a.yar":          `include "notes.txt"`,
		"ext/notes.txt":      "secret notes",
		"link/a.yar":         ok,
		"linkok/a.yar":       ok,
		"pipe/a.yar":         ok,
		"up/sub/a.yar":       `include "../lib/b.yar"`,
		"up/lib/b.yar":       ok,
		"twice/a.yar":        `include "inc/b.yar" include "./inc/b.yar" rule x { condition: ok }`,
		"twice/inc/b.yar":    ok,
		"configured/any.txt": ok,
	})
	p := filepath.Join(dir, "abs/a.yar")
	os.WriteFile(p, []byte(`include "`+dir+`/shadow"`), 0o644)
	for link, target := range map[string]string{"link/b.yar": "shadow", "linkok/b.yar": "linkok/a.yar", "rules": "up"} {
		if err := os.Symlink(filepath.Join(dir, target), filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe/b.yar"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"abs", "rel", "outside", "ext", "link", "pipe"} {
		_, err := Load([]string{filepath.Join(dir, d)}, nil)
		if err == nil {
			t.Errorf("%s: no error", d)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error quotes the file: %v", d, err)
		}
	}
	for _, d := range []string{"linkok", "up", "rules", "twice", "configured/any.txt"} {
		if rs, err := Load([]string{filepath.Join(dir, d)}, nil); err != nil || rs.Len() == 0 {
			t.Errorf("%s: %v", d, err)
		} else if d == "twice" && len(rs.Skipped) > 0 {
			t.Errorf("included twice: %v", rs.Skipped)
		}
	}
}

func TestRootRefusesRulesOthersCanChange(t *testing.T) {
	dir := writeFiles(t, map[string]string{"rules/sub/a.yar": `rule ok { condition: true }`})
	rules := filepath.Join(dir, "rules")
	uid := uint32(0)
	owner = func(fs.FileInfo) (uint32, bool) { return uid, true }
	defer func() { geteuid, owner = os.Geteuid, ownerOf }()
	for _, rel := range []string{"sub/a.yar", "sub", "."} {
		p := filepath.Join(rules, rel)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, bits := range []os.FileMode{0o020, 0o002} {
			if err := os.Chmod(p, info.Mode().Perm()|bits); err != nil {
				t.Fatal(err)
			}
			geteuid = func() int { return 0 }
			if _, err := Load([]string{rules}, nil); err == nil || !strings.Contains(err.Error(), "writable by other users") {
				t.Errorf("%s with %o: %v", rel, bits, err)
			}
			// An ordinary user reads their own rules.
			geteuid = func() int { return 1000 }
			if _, err := Load([]string{rules}, nil); err != nil {
				t.Errorf("%s: %v", rel, err)
			}
		}
		if err := os.Chmod(p, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	geteuid = func() int { return 0 }
	if _, err := Load([]string{rules}, nil); err != nil {
		t.Errorf("rules of root: %v", err)
	}
	uid = 1000
	if _, err := Load([]string{rules}, nil); err == nil || !strings.Contains(err.Error(), "owned by user 1000") {
		t.Errorf("rules of another user: %v", err)
	}
	// The real owner.
	info, err := os.Stat(rules)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ownerOf(info); !ok || int(got) != os.Geteuid() {
		t.Errorf("owner %d %v, want %d", got, ok, os.Geteuid())
	}
}

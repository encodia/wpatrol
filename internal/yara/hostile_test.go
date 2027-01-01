//go:build unix

package yara

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	if i, err := rs.Match(context.Background(), File{Data: []byte("x"), Size: 1}); i != -1 || err == nil || !strings.Contains(err.Error(), "rule broken: bug") {
		t.Errorf("%d %v", i, err)
	}
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Whatever the umask: root refuses rules that others can change.
	defer syscall.Umask(syscall.Umask(0o022))
	if err := os.Chmod(dir, 0o755); err != nil {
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
	owner = func(fs.FileInfo) (uint32, uint32, bool) { return uid, 1000, true }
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
	if got, _, ok := ownerOf(info); !ok || int(got) != os.Geteuid() {
		t.Errorf("owner %d %v, want %d", got, ok, os.Geteuid())
	}
}

// root makes every file look like it belongs to root, except those named.
func asRoot(t *testing.T, others ...string) {
	t.Helper()
	geteuid = func() int { return 0 }
	owner = func(info fs.FileInfo) (uint32, uint32, bool) {
		for _, o := range others {
			if info.Name() == o {
				return 1000, 1000, true
			}
		}
		return 0, 0, true
	}
	t.Cleanup(func() { geteuid, owner = os.Geteuid, ownerOf })
}

// A configured link that an ordinary user can change must not lead root to
// any file: the error would quote it.
func TestRootChecksConfiguredLinks(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"shadow":         "secret:x",
		"home/dir/x":     "",
		"safe/rules.yar": `rule ok { condition: true }`,
	})
	link := func(from, to string) string {
		p := filepath.Join(dir, from)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	byUser := link("home/rules.yar", filepath.Join(dir, "shadow"))
	ofUser := link("bob.yar", "safe/rules.yar")
	throughHome := link("via", "home/../safe")
	safe := link("current", "./safe")
	asRoot(t, "home", "bob.yar")
	for _, p := range []string{byUser, ofUser, filepath.Join(throughHome, "rules.yar")} {
		_, err := Load([]string{p}, nil)
		if err == nil || !strings.Contains(err.Error(), "not by root") || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{safe, filepath.Join(safe, "rules.yar")} {
		if rs, err := Load([]string{p}, nil); err != nil || rs.Len() != 1 {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// Small files that would ask for a lot of memory or time.
func TestExpensiveRulesAreSkipped(t *testing.T) {
	rep := strings.Repeat
	chain := "import \"pe\" rule r0 { condition: pe.x }\n"
	for i := 1; i < 10000; i++ {
		chain += fmt.Sprintf("rule r%d { condition: r%d }\n", i, i-1)
	}
	strs := "rule r { strings: "
	for i := range 10000 {
		strs += fmt.Sprintf(`$a%d = "x%d" `, i, i)
	}
	sets := strs + "condition: any of them" + rep(" or 2 of ($*)", 10000) + " }"
	regexes := ""
	for i := range 200 {
		regexes += fmt.Sprintf("rule r%d { strings: $a = /%sx%d/ condition: $a }\n", i, rep("[a-c]{1000}", 10), i)
	}
	for name, c := range map[string]struct{ src, reason string }{
		"chain of skipped rules": {chain, "uses rule r"},
		"sets":                   {sets, "strings in sets"},
		"one regex":              {`rule r { strings: $a = /` + rep("[a-c]{1000}", 400) + `/ condition: $a }`, "too large"},
		"many regexes":           {regexes, "instructions"},
		"nested repeats":         {`rule r { strings: $a = /((a{100}){100}){100}/ condition: $a }`, "RE2"},
		"hex branches":           {"rule r { strings: $a = { 41 " + rep("[0-9] 41 ", 300) + "} condition: $a }", "variable jumps"},
		"long text in errors":    {`rule r { condition: ` + rep("x", 1<<20) + ` }`, "unknown identifier"},
	} {
		rs, err := Parse("x.yar", []byte(c.src))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(rs.Skipped) == 0 {
			t.Errorf("%s: nothing skipped", name)
			continue
		}
		last := rs.Skipped[len(rs.Skipped)-1]
		if !strings.Contains(last.Reason, c.reason) {
			t.Errorf("%s: %s", name, last.Reason)
		}
		for _, s := range rs.Skipped {
			if len(s.Reason) > 1000 {
				t.Fatalf("%s: reason of %d bytes", name, len(s.Reason))
			}
		}
	}
	if _, err := Parse("x.yar", []byte("rule "+rep("x", 1<<20)+" { condition: true }")); err == nil || len(err.Error()) > 1000 {
		t.Error("long name")
	}
}

// Matching ends at the deadline, whatever takes the time, and when the scan
// is interrupted.
func TestMatchingIsInterrupted(t *testing.T) {
	defer func(d time.Duration) { maxTime = d }(maxTime)
	maxTime = 300 * time.Millisecond
	rep := strings.Repeat
	same := ""
	for i := range 20000 {
		same += fmt.Sprintf(`$s%d = "aaaaaaaa" `, i)
	}
	hexes := ""
	for i := range 2000 {
		hexes += fmt.Sprintf("rule h%d { strings: $h = { 61 61 [0-] 61 61 [0-] 62 %02x %02x } condition: $h }\n", i, i/256, i%256)
	}
	data := []byte(rep("a", 2<<20))
	for name, src := range map[string]string{
		"regex":          `rule r { strings: $a = /` + rep("[a-c]{0,1000}", 15) + `x/ condition: $a }`,
		"regex restarts": `rule r { strings: $a = /a(.*b)?/s condition: #a == 5 }`,
		"same strings":   `rule r { strings: ` + same + `condition: #s1 == 1 and #s2 == 1 }`,
		"hex strings":    hexes,
	} {
		rs := mustParse(t, src)
		start := time.Now()
		_, err := rs.Match(context.Background(), File{Data: data, Size: int64(len(data))})
		took := time.Since(start)
		if !errors.Is(err, ErrLimit) && took > maxTime {
			t.Errorf("%s: %v after %v", name, err, took)
		}
		// Far more than it takes, for slow machines and the race detector.
		if took > 20*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := mustParse(t, `rule r { strings: $a = "abcd" condition: $a }`).Match(ctx, File{Data: data, Size: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// Padding that almost matches must not hide what follows it.
func TestPaddingDoesNotHideMatches(t *testing.T) {
	for _, src := range []string{
		`rule r { strings: $h = { 24 [0-200] 65 76 61 6c 28 } condition: $h }`,
		`rule r { strings: $h = { 24 [0-] 65 76 61 6c 28 } condition: $h }`,
		`rule r { strings: $h = { 24 ( 24 | 24 24 | 78 ) [0-300] ( 65 | 24 24 ) [0-3] 76 61 6c 28 } condition: $h }`,
		`rule r { strings: $a = "$" condition: $a in (filesize - 9 .. filesize) }`,
	} {
		rs := mustParse(t, src)
		pad := strings.Repeat("$", 500000)
		if got := matched(rs, pad+"x eval($x"); got != "r" {
			t.Errorf("%s: %q", src, got)
		}
		if got := matched(rs, pad+strings.Repeat(" ", 20)); got != "" {
			t.Errorf("%s: %q without the payload", src, got)
		}
	}
}

// Regular expressions match bytes, as in YARA, and not UTF-8 characters.
func TestRegexBytes(t *testing.T) {
	long := strings.Repeat("é", 3000)
	for _, c := range []struct{ cond, regex, data, want string }{
		{"$r", `/eval..x/`, "evaléx", "r"},
		{"$r", `/eval.x/`, "evaléx", ""},
		{"$r", `/eval[^;]{8}x/`, "evaléééé" + "x", "r"},
		{"$r", `/a\W\Wb/`, "aéb", "r"},
		{"$r", `/[^\x00-\x7f]{4}/`, "éé", "r"},
		{"$r", `/\xc3\xa9x/`, "éx", "r"},
		{"$r", `/caffé/`, "un caffé", "r"},
		{"$r", `/\xff\xfe/ wide`, "\xff\x00\xfe\x00", "r"},
		{"$r", `/a.b/`, "a\xffb", "r"},
		{"@r[1] == 6000 and !r[1] == 6", `/eva.\(./`, long + "eval(é", "r"},
		{"#r == 2 and @r[2] == 6007", `/eval\(./`, long + "eval(é" + "eval(é", "r"},
		{"#r == 2", `/\bab/`, "ab abab ab", ""},
		{"#r == 3 and @r[3] == 8", `/\bab/`, "ab abab ab", "r"},
		{"#r == 1", `/^a/`, "aaa", "r"},
		{"@r[2] == 6005", `/\bab/`, "ab" + long + " \xe9ab", ""},
		{"@r[2] == 6003", `/\bab/`, "ab" + long + " ab", "r"},
	} {
		rs := mustParse(t, `rule r { strings: $r = `+c.regex+` condition: `+c.cond+` }`)
		if got := matched(rs, c.data); got != c.want {
			t.Errorf("%s with %s: %q, want %q", c.regex, c.cond, got, c.want)
		}
	}
}

// A file that cannot be read does not turn off the others, and nothing is
// lost silently.
func TestLoadKeepsTheGoodFiles(t *testing.T) {
	const ok = `rule ok { condition: true }`
	dir := writeFiles(t, map[string]string{
		"mixed/0.yar":        `rule lost { condition: true } garbage`,
		"mixed/1.yar":        ok,
		"mixed/2.yar":        `include "inc/x.yar" }`,
		"mixed/inc/x.yar":    `rule included { condition: true }`,
		"empty/a.yar":        " \n",
		"empty/b.yar":        ok,
		"only/a.yar":         "\n",
		"comments/a.yar":     "// nothing here",
		"comments/b.yar":     ok,
		"skipped/a.yar":      `rule a { condition: pe.x }`,
		"global/a.yar":       `global rule g { condition: pe.x } rule a { condition: true }`,
		"global/b.yar":       ok,
		"control/a.yar":      "rule a { condition: true } include \"\x1b[2J\nfake\"",
		"disabled/rules.yar": ok,
	})
	for _, c := range []struct {
		path  string
		rules int
		err   string
	}{
		{"mixed", 2, "0.yar: line 1"}, {"empty", 1, "a.yar: the file is empty"}, {"only", 0, "empty"}, {"comments", 1, ""},
		{"skipped", 0, "no rule to look for (1 skipped)"}, {"global", 1, "global rule g could not be loaded"},
		{"control", 0, "include"}, {"missing", 0, "no such file"},
	} {
		rs, err := Load([]string{filepath.Join(dir, c.path)}, nil)
		if rs == nil || rs.Len() != c.rules || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) && c.path != "control" {
			t.Errorf("%s: %+v %v", c.path, rs.Len(), err)
		}
		if err != nil && strings.ContainsAny(err.Error(), "\x1b\n") {
			t.Errorf("%s: control characters in %q", c.path, err)
		}
	}
	if rs, err := Load([]string{filepath.Join(dir, "missing"), filepath.Join(dir, "comments")}, nil); err == nil || rs.Len() != 1 {
		t.Errorf("a missing path: %v", err)
	}
	if _, err := Load([]string{filepath.Join(dir, "disabled")}, []string{"ok"}); err != nil {
		t.Errorf("rules all disabled by the configuration: %v", err)
	}
}

func TestPrioritise(t *testing.T) {
	rs := mustParse(t, `rule a { condition: true } rule b { condition: true } rule c { condition: true }`)
	rank := map[string]int{"a": 1, "b": 2, "c": 2}
	rs.Prioritise(func(r *Rule) int { return rank[r.Name] })
	if got := matched(rs, "x"); got != "b" {
		t.Errorf("%s", got)
	}
}

func TestWideAndASCIIAtTheSameOffset(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $a = "a" wide ascii $b = /[ab]/ wide ascii condition: #a == 2 and #b == 2 and !a[1] == 2 and !b[2] == 1 }`)
	if got := matched(rs, "a\x00-a"); got != "r" {
		t.Errorf("%q", got)
	}
}

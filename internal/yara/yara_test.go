package yara

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParse(t *testing.T, src string) *Rules {
	t.Helper()
	rs, err := Parse("test.yar", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rs.Skipped {
		t.Fatalf("rule %s skipped: %s", s.Rule, s.Reason)
	}
	return rs
}

// matched returns the name of the first rule that matches data, or "".
func matched(rs *Rules, data string) string {
	return matchedFile(rs, File{Data: []byte(data), Size: int64(len(data))})
}

func matchedFile(rs *Rules, f File) string {
	i, err := rs.Match(f)
	if err != nil {
		return "error: " + err.Error()
	}
	if i >= 0 {
		return rs.Rule(i).Name
	}
	return ""
}

func TestConditions(t *testing.T) {
	cases := []struct {
		name, rule string
		match      []string
		noMatch    []string
	}{
		{
			name:    "text",
			rule:    `rule r { strings: $a = "eval(" condition: $a }`,
			match:   []string{"<?php eval($x);"},
			noMatch: []string{"<?php EVAL($x);", "evaluate"},
		},
		{
			name:    "nocase",
			rule:    `rule r { strings: $a = "eval(" nocase condition: $a }`,
			match:   []string{"<?php EvAl($x);"},
			noMatch: []string{"<?php evl($x);"},
		},
		{
			name:    "fullword",
			rule:    `rule r { strings: $a = "shell" fullword condition: $a }`,
			match:   []string{"a shell here", "shell", "(shell)"},
			noMatch: []string{"shells", "myshell", "shell2"},
		},
		{
			name:    "wide",
			rule:    `rule r { strings: $a = "ab" wide condition: $a }`,
			match:   []string{"xa\x00b\x00y"},
			noMatch: []string{"ab"},
		},
		{
			name:  "wide and ascii",
			rule:  `rule r { strings: $a = "ab" wide ascii condition: $a }`,
			match: []string{"xa\x00b\x00y", "ab"},
		},
		{
			name:    "escapes",
			rule:    `rule r { strings: $a = "a\"b\\c\x41\n" condition: $a }`,
			match:   []string{"a\"b\\cA\n"},
			noMatch: []string{`a"b\cA`},
		},
		{
			name:    "hex with wildcards, jumps and alternatives",
			rule:    `rule r { strings: $h = { 3C 3F ( 70 68 70 | 3D ) [0-4] 65 7? 61 6C } condition: $h }`,
			match:   []string{"<?php eval", "<?= eval", "<?php  \teval", "<?phpexal"},
			noMatch: []string{"<?php       eval", "<?js eval"},
		},
		{
			name:    "hex with nibble and negation",
			rule:    `rule r { strings: $h = { 41 ?2 ~43 } condition: $h }`,
			match:   []string{"A2D", "ARx"},
			noMatch: []string{"A2C", "A3D"},
		},
		{
			name:    "hex with unbounded jump",
			rule:    `rule r { strings: $h = { 61 [2-] 62 } condition: $h }`,
			match:   []string{"a12b", "a1234567b"},
			noMatch: []string{"a1b", "ab"},
		},
		{
			name:    "regex",
			rule:    `rule r { strings: $r = /eval\s*\(\s*base64_decode/ condition: $r }`,
			match:   []string{"eval (base64_decode('x'))"},
			noMatch: []string{"EVAL(base64_decode('x'))", "eval(gzinflate("},
		},
		{
			name:    "regex flags",
			rule:    `rule r { strings: $r = /a.b/is condition: $r }`,
			match:   []string{"A\nB"},
			noMatch: []string{"A\n\nB"},
		},
		{
			name:    "regex open repeat",
			rule:    `rule r { strings: $r = /ab{,2}c/ condition: $r }`,
			match:   []string{"ac", "abbc"},
			noMatch: []string{"abbbc"},
		},
		{
			name:    "regex nocase and fullword",
			rule:    `rule r { strings: $r = /sys[a-z]+/ nocase fullword condition: $r }`,
			match:   []string{"SYSTEM(", "x system"},
			noMatch: []string{"xsystem"},
		},
		{
			name:    "wide regex",
			rule:    `rule r { strings: $r = /ev[a-z]l\s?\(/ wide condition: $r }`,
			match:   []string{"e\x00v\x00a\x00l\x00(\x00"},
			noMatch: []string{"eval("},
		},
		{
			name:  "wide and ascii regex",
			rule:  `rule r { strings: $r = /ev.l/ nocase wide ascii fullword condition: #r == 2 }`,
			match: []string{"EVAL e\x00v\x00X\x00l\x00"},
		},
		{
			name:    "any of them",
			rule:    `rule r { strings: $a = "one" $b = "two" condition: any of them }`,
			match:   []string{"one", "two"},
			noMatch: []string{"three"},
		},
		{
			name:    "all of them",
			rule:    `rule r { strings: $a = "one" $b = "two" condition: all of them }`,
			match:   []string{"one two"},
			noMatch: []string{"one", "two"},
		},
		{
			name:    "N of set with wildcard",
			rule:    `rule r { strings: $s1 = "a1" $s2 = "a2" $s3 = "a3" $x = "x" condition: 2 of ($s*) }`,
			match:   []string{"a1 a3"},
			noMatch: []string{"a1 x", "a2"},
		},
		{
			name:    "none of",
			rule:    `rule r { strings: $a = "good" $b = "bad" condition: none of ($a) and $b }`,
			match:   []string{"bad"},
			noMatch: []string{"good bad"},
		},
		{
			name:    "counts and arithmetic",
			rule:    `rule r { strings: $a = "x" condition: #a > 2 and #a * 2 <= 10 }`,
			match:   []string{"xxx", "xxxxx"},
			noMatch: []string{"xx", "xxxxxx"},
		},
		{
			name:    "overlapping matches are counted",
			rule:    `rule r { strings: $a = "aa" condition: #a == 3 }`,
			match:   []string{"aaaa"},
			noMatch: []string{"aaa"},
		},
		{
			name:    "offsets, at and in",
			rule:    `rule r { strings: $a = "<?php" $b = "eval" condition: $a at 0 and $b in (5..20) and @b[1] > @a and !b[1] == 4 }`,
			match:   []string{"<?php eval"},
			noMatch: []string{" <?php eval", "<?php                       eval"},
		},
		{
			name:    "filesize and size units",
			rule:    `rule r { strings: $a = "x" condition: $a and filesize < 1KB }`,
			match:   []string{"x"},
			noMatch: []string{"x" + strings.Repeat(" ", 1024)},
		},
		{
			name:    "uint16 and uint32be",
			rule:    `rule r { condition: uint16(0) == 0x3f3c and uint32be(1) == 0x3f706870 }`,
			match:   []string{"<?php"},
			noMatch: []string{"<?ph", "<%php"},
		},
		{
			name:    "undefined offset is false",
			rule:    `rule r { strings: $a = "a" condition: not (@a[2] > 0) and $a }`,
			match:   []string{"a"},
			noMatch: []string{},
		},
		{
			name:    "not, or and parentheses",
			rule:    `rule r { strings: $a = "a" $b = "b" $c = "c" condition: ($a or $b) and not $c }`,
			match:   []string{"a", "b"},
			noMatch: []string{"ac", "c", ""},
		},
		{
			name: "rule references and private rules",
			rule: `private rule php { strings: $p = "<?php" condition: $p at 0 }
				rule shell { strings: $s = "system(" condition: php and $s }`,
			match:   []string{"<?php system($_GET[1]);"},
			noMatch: []string{"<?php echo 1;", "system(", "x<?php system("},
		},
		{
			name: "global rules",
			rule: `global private rule small { condition: filesize < 20 }
				rule a { strings: $a = "evil" condition: $a }`,
			match:   []string{"evil"},
			noMatch: []string{"evil" + strings.Repeat(" ", 30)},
		},
		{
			name:  "anonymous strings",
			rule:  `rule r { strings: $ = "one" $ = "two" condition: all of ($*) }`,
			match: []string{"one two"}, noMatch: []string{"one"},
		},
		{
			name: "comments, meta and tags",
			rule: `/* header */
				rule r : webshell php {
					meta:
						description = "test // not a comment"
						score = 70
						active = true
						neg = -1
					strings:
						$a = "x" // trailing comment
						$h = { 41 /* inner */ 42 }
					condition:
						$a or $h
				}`,
			match: []string{"x", "AB"}, noMatch: []string{"A B"},
		},
	}
	for _, c := range cases {
		rs := mustParse(t, c.rule)
		for _, m := range c.match {
			if matched(rs, m) == "" {
				t.Errorf("%s: no match on %q", c.name, m)
			}
		}
		for _, m := range c.noMatch {
			if got := matched(rs, m); got != "" {
				t.Errorf("%s: %s matches %q", c.name, got, m)
			}
		}
	}
}

func TestMeta(t *testing.T) {
	rs := mustParse(t, `rule r : a b { meta: description = "desc" score = 0x10 severity = "high" description = "second" condition: true }`)
	r := rs.Rule(0)
	if r.Meta["description"] != "desc" || r.Meta["score"] != "16" || r.Meta["severity"] != "high" {
		t.Errorf("meta: %v", r.Meta)
	}
	if strings.Join(r.Tags, ",") != "a,b" {
		t.Errorf("tags: %v", r.Tags)
	}
}

func TestUnsupportedRulesAreSkipped(t *testing.T) {
	src := `import "pe"
		rule ok { strings: $a = "ok" condition: $a }
		rule module { condition: pe.number_of_sections == 1 }
		rule loop { strings: $a = "a" condition: for any i in (1..#a): (@a[i] < 10) }
		rule xored { strings: $a = "a" xor condition: $a }
		rule b64 { strings: $a = "abc" base64 condition: $a }
		rule backref { strings: $a = /(a)\1/ condition: $a }
		rule lookahead { strings: $a = /a(?=b)/ condition: $a }
		rule highbyte { strings: $a = /\xff\xfe/ condition: $a }
		rule wideregex { strings: $a = /\babc/ wide condition: $a }
		rule percent { strings: $a = "a" $b = "b" condition: 50% of them }
		rule strop { condition: "a" contains "b" }
		rule depends { condition: module and ok }
		rule broken { strings: $a = "a" condition: $b }
		rule ok { condition: true }
		rule last { strings: $a = "last" condition: $a and ok }`
	rs, err := Parse("set.yar", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 2 {
		t.Errorf("loaded %d rules, want 2 (ok, last)", rs.Len())
	}
	want := map[string]string{
		"module": "module pe", "loop": "for loops", "xored": "modifier xor", "b64": "modifier base64",
		"backref": "RE2", "lookahead": "RE2", "highbyte": "above 0x7f", "wideregex": "wide regular expression with \\b",
		"percent": "percentages", "strop": "text in conditions", "depends": "uses rule module",
		"broken": "syntax error: line 1: undefined string $b", "ok": "same name",
	}
	got := map[string]string{}
	for _, s := range rs.Skipped {
		got[s.Rule] = s.Reason
		if s.File != "set.yar" {
			t.Errorf("%s: file %q", s.Rule, s.File)
		}
	}
	for name, reason := range want {
		if !strings.Contains(got[name], strings.TrimPrefix(reason, "syntax error: line 1: ")) {
			t.Errorf("%s: reason %q, want %q", name, got[name], reason)
		}
	}
	if len(got) != len(want) {
		t.Errorf("skipped: %v", got)
	}
	if matched(rs, "last ok") != "ok" || matched(rs, "last") != "" {
		t.Errorf("loaded rules do not match")
	}
}

func TestSkippedGlobalRuleSkipsTheFile(t *testing.T) {
	src := `rule before { strings: $a = "a" condition: $a }
		global rule g { condition: pe.is_pe }
		rule after { strings: $a = "a" condition: $a }`
	rs, err := Parse("g.yar", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 0 || len(rs.Skipped) != 3 {
		t.Errorf("loaded %d, skipped %v", rs.Len(), rs.Skipped)
	}
}

func TestInclude(t *testing.T) {
	dir := t.TempDir()
	for name, src := range map[string]string{
		"main.yar":           `include "lists/ok.yar" rule shell { strings: $a = "shell" condition: $a and not Legit }`,
		"lists/ok.yar":       `import "hash" private rule Legit { condition: hash.sha1(0, filesize) == "` + "A9993E364706816ABA3E25717850C26C9CD0D89D" + `" }`,
		"loop/a.yar":         `include "b.yar"`,
		"loop/b.yar":         `include "a.yar"`,
		"missing/main.yar":   `include "nothere.yar"`,
		"badinclude/inc.yar": `rule x {`,
		"badinclude/m.yar":   `include "inc.yar"`,
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := Load([]string{filepath.Join(dir, "main.yar")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Files != 2 || rs.Len() != 1 {
		t.Errorf("files %d, rules %d", rs.Files, rs.Len())
	}
	// "abc" has the SHA-1 of the list: legitimate.
	if matched(rs, "shell") != "shell" || matched(rs, "abc") != "" {
		t.Error("include or hash not applied")
	}
	// A directory that contains the included file loads it once.
	if rs, err := Load([]string{dir + "/main.yar", dir + "/lists"}, nil); err != nil || rs.Len() != 1 || len(rs.Skipped) != 0 {
		t.Errorf("included file loaded twice: %v %v", err, rs.Skipped)
	}
	for _, bad := range []string{"loop/a.yar", "missing/main.yar", "badinclude/m.yar"} {
		if _, err := Load([]string{filepath.Join(dir, bad)}, nil); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	if _, err := Parse("x.yar", []byte(`include "a.yar"`)); err == nil {
		t.Error("Parse cannot read includes")
	}
}

func TestFileErrors(t *testing.T) {
	for name, src := range map[string]string{
		"unterminated rule":    `rule a { condition: true`,
		"unterminated string":  `rule a { strings: $a = "abc condition: $a }`,
		"unterminated comment": `/* rule a { condition: true }`,
		"garbage":              `hello`,
		"bad rule name":        `rule 1a { condition: true }`,
		"missing brace":        `rule a condition: true }`,
	} {
		if _, err := Parse("x.yar", []byte(src)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSyntaxErrorsSkipTheRule(t *testing.T) {
	for name, src := range map[string]string{
		"empty hex":           `rule a { strings: $h = { } condition: $h }`,
		"hex jump at start":   `rule a { strings: $h = { [2] 41 } condition: $h }`,
		"bad hex byte":        `rule a { strings: $h = { 4G } condition: $h }`,
		"bad jump":            `rule a { strings: $h = { 41 [4-2] 42 } condition: $h }`,
		"unclosed alt":        `rule a { strings: $h = { 41 ( 42 | 43 } condition: $h }`,
		"no condition":        `rule a { strings: $a = "a" }`,
		"duplicated string":   `rule a { strings: $a = "a" $a = "b" condition: $a }`,
		"unknown identifier":  `rule a { condition: nothere }`,
		"empty text":          `rule a { strings: $a = "" condition: $a }`,
		"trailing tokens":     `rule a { condition: true true }`,
		"modifier on hex":     `rule a { strings: $h = { 41 } nocase condition: $h }`,
		"them without string": `rule a { condition: any of them }`,
	} {
		rs, err := Parse("x.yar", []byte(src))
		if err != nil {
			t.Errorf("%s: file error %v", name, err)
			continue
		}
		if rs.Len() != 0 || len(rs.Skipped) != 1 {
			t.Errorf("%s: loaded %d, skipped %v", name, rs.Len(), rs.Skipped)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/shells.yar", `rule SUSP_generic { strings: $a = "eval" condition: $a } rule webshell { strings: $a = "FilesMan" condition: $a }`)
	write("a/sub/more.YARA", `rule webshell { strings: $a = "c99" condition: $a }`)
	write("a/readme.txt", `not a rule`)
	single := filepath.Join(dir, "single.rules")
	write("single.rules", `rule single { strings: $a = "single" condition: $a }`)

	rs, err := Load([]string{filepath.Join(dir, "a"), single}, []string{"SUSP_*", "NOPE_*"})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Files != 3 || rs.Len() != 3 || rs.Disabled() != 1 {
		t.Errorf("files %d, rules %d, disabled %d", rs.Files, rs.Len(), rs.Disabled())
	}
	if len(rs.UnusedDisable) != 1 || rs.UnusedDisable[0] != "NOPE_*" {
		t.Errorf("unused disable: %v", rs.UnusedDisable)
	}
	if got := matched(rs, "eval"); got != "" {
		t.Errorf("disabled rule matched: %s", got)
	}
	i, err := rs.Match(File{Data: []byte("c99"), Size: 3})
	if err != nil || i < 0 || !strings.HasSuffix(rs.Rule(i).File, "more.YARA") {
		t.Errorf("rule of the second file: %d", i)
	}
	d1 := rs.Digest()
	rs2, _ := Load([]string{filepath.Join(dir, "a"), single}, nil)
	if rs2.Digest() == d1 {
		t.Error("digest ignores the disable patterns")
	}
	write("single.rules", `rule single { strings: $a = "changed" condition: $a }`)
	rs3, _ := Load([]string{filepath.Join(dir, "a"), single}, []string{"SUSP_*", "NOPE_*"})
	if rs3.Digest() == d1 {
		t.Error("digest ignores a changed file")
	}

	for name, args := range map[string][2][]string{
		"missing path":  {{filepath.Join(dir, "nothere")}, nil},
		"empty dir":     {{t.TempDir()}, nil},
		"bad pattern":   {{single}, {"["}},
		"invalid rules": {{filepath.Join(dir, "a", "readme.txt")}, nil},
	} {
		if _, err := Load(args[0], args[1]); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestHexBudget(t *testing.T) {
	// Nested alternatives and jumps on data that almost matches everywhere
	// must end quickly.
	rs := mustParse(t, `rule r { strings: $h = { 61 [0-] ( 61 | 61 61 ) [0-] ( 61 | 61 61 ) [0-] 62 } condition: $h }`)
	data := strings.Repeat("a", 64<<10)
	if matched(rs, data) != "" {
		t.Error("unexpected match")
	}
}

func TestRegexLiterals(t *testing.T) {
	for src, want := range map[string]string{
		`eval\s*\(\s*base64_decode`:    "base64_decode",
		`(?i)FilesMan`:                 "filesman",
		`a(bc|de)f`:                    "abcf,adef",
		`(foo)+bar`:                    "foo",
		`(ldap|rmi|dns)://[a-z]+`:      "ldap://,rmi://,dns://",
		`Prynt|World|Dark ?Eye`:        "prynt,world,dark eye,darkeye",
		`[!&]inject(=ok)?`:             "!inject=ok,!inject,&inject=ok,&inject",
		`x*`:                           "",
		`(a|b)`:                        "",
		`\$_(GET|POST)\[[^\]]+\]\s*\(`: "$_get[,$_post[",
	} {
		p, err := newRegexPattern("$r", src, "", map[string]bool{})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range p.regexes[0].lits {
			got = append(got, string(l))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: literals %q, want %q", src, got, want)
		}
	}
}

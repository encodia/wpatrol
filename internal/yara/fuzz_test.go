package yara

import (
	"context"
	"testing"
)

// Rule files come from the configuration, but the files they are matched
// on are written by attackers: neither may crash or hang a scan.

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`rule a { strings: $a = "x" nocase wide $h = { 41 ( 42 | 43 ?4 ) [1-3] ~45 } $r = /a.b/is condition: any of them and filesize < 1KB }`,
		`private rule p { condition: uint16(0) == 0x3f3c } global rule g { condition: true } rule r : t { meta: a = "b" condition: p and not g or #a > 1 }`,
		`rule a { strings: $a = "a" condition: $a at 0 and $a in (0..10) and @a[1] + !a[1] < 5 }`,
		`import "pe" rule a { condition: pe.x }`, `rule a { condition: for any i in (1..2): (true) }`,
		`rule a { strings: $h = { 68 [9223372036854775807] ?? } condition: $h or uint16(9223372036854775807) == 1 }`,
		`import "hash" rule a { condition: hash.md5(9223372036854775800, 100) == "x" or uint32(filesize - 4) == 0 }`,
		"", "rule", "rule a {", `"`, "/*", "{", "$a = {",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		rs, err := Parse("fuzz.yar", []byte(src))
		if err == nil {
			data := []byte("<?php eval(base64_decode('x')); AB\x00C")
			for _, file := range []File{{Data: data, Size: int64(len(data))}, {Data: data, Size: 5000, Head: 10, Tail: 11}} {
				// Match turns panics into errors.
				if _, err := rs.Match(context.Background(), file); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

var fuzzRules = `
private rule php { condition: uint16(0) == 0x3f3c }
rule text { strings: $a = "eval(" nocase fullword $b = "system" wide ascii condition: php and ($a or #b > 2) }
rule hexes { strings: $h = { 3C 3F [0-16] ( 65 76 61 6C | 61 73 73 65 72 74 ) [1-] 28 } $j = { 5F 30 78 ?? ?? [2-8] ~3B } condition: any of them }
rule regex { strings: $r = /\$_(GET|POST|REQUEST)\s*\[[^\]]{1,40}\]\s*\(/ nocase $s = /(base64_decode|gzinflate)\s*\(\s*['"][A-Za-z0-9+\/=]{100,}/ condition: $r or $s }
rule offsets { strings: $a = "a" condition: #a > 3 and @a[#a] - @a[1] > 10 and !a[2] == 1 }
`

func FuzzMatch(f *testing.F) {
	rs, err := Parse("fuzz.yar", []byte(fuzzRules))
	if err != nil || len(rs.Skipped) > 0 {
		f.Fatal(err, rs.Skipped)
	}
	for _, s := range []string{
		"<?php eval($x);", "<?php system system system", "<?php  assert($x)", "$_GET['a']($_POST['b']);",
		"_0x1a2b33cc", "a  a  a  a  a  a  a", "", "\x00", "<?",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := rs.Match(context.Background(), File{Data: data, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
	})
}

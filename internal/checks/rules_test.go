package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/yara"
)

const testRules = `
rule Webshell_Test {
	meta:
		description = "test web shell"
		severity = "critical"
	strings:
		$a = "wso_test_marker"
	condition:
		$a
}
rule JS_Test {
	strings:
		$a = { 76 61 72 20 5F 74 65 73 74 5F 6A 73 } // "var _test_js"
	condition:
		$a
}
rule SUSP_Generic {
	strings:
		$a = "generic_marker"
	condition:
		$a
}
`

func loadTestRules(t *testing.T, src string, disable ...string) *yara.Rules {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "test.yar")
	write(t, p, src)
	// Root refuses rules that others can change, whatever the umask.
	if err := errors.Join(os.Chmod(dir, 0o755), os.Chmod(p, 0o644)); err != nil {
		t.Fatal(err)
	}
	rs, err := yara.Load([]string{p}, disable)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestContentMalwareRules(t *testing.T) {
	content := t.TempDir()
	p := func(rel string) string { return filepath.Join(content, filepath.FromSlash(rel)) }
	write(t, p("plugins/shop/x.php"), "<?php // wso_test_marker")
	write(t, p("themes/t/app.js"), "var _test_js = 1;")
	write(t, p("plugins/shop/generic.php"), "<?php // generic_marker")
	// Built-in signatures come first.
	write(t, p("plugins/shop/both.php"), "<?php @eval(base64_decode('x')); // wso_test_marker")
	write(t, p("plugins/shop/.htaccess"), "# wso_test_marker")
	write(t, p("plugins/shop/clean.php"), "<?php echo 1;")

	env := &Env{MalwareRules: loadTestRules(t, testRules, "SUSP_*")}
	fs, err := NewContentMalware(env).Run(t.Context(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]findings.Finding{}
	for _, f := range fs {
		rel, _ := filepath.Rel(content, f.Path)
		got[filepath.ToSlash(rel)] = f
	}
	if len(got) != 3 {
		t.Errorf("findings:\n%s", messages(fs))
	}
	if f := got["plugins/shop/x.php"]; f.Severity != findings.Critical || f.Message != "malware rule (YARA): Webshell_Test (test.yar): test web shell" {
		t.Errorf("x.php: %v %q", f.Severity, f.Message)
	}
	if f := got["themes/t/app.js"]; f.Severity != findings.High || !strings.Contains(f.Message, "JS_Test") {
		t.Errorf("app.js: %v %q", f.Severity, f.Message)
	}
	if f := got["plugins/shop/both.php"]; !strings.HasPrefix(f.Message, "malware signature: ") {
		t.Errorf("both.php: %q", f.Message)
	}
}

func TestContentMalwareRulesCache(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins/shop/x.php"), "<?php // wso_test_marker")
	write(t, filepath.Join(content, "plugins/shop/y.php"), "<?php // other_marker")
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	state := t.TempDir()
	reads := 0
	readForScan = func(p string, size int64) ([]byte, error) { reads++; return readHeadTail(p, size) }
	defer func() { readForScan = readHeadTail }()

	scan := func(rules *yara.Rules) []findings.Finding {
		t.Helper()
		reads = 0
		fs, err := NewContentMalware(&Env{StateDir: state, MalwareRules: rules}).Run(t.Context(), site)
		identified(t, fs)
		if err != nil {
			t.Fatal(err)
		}
		return fs
	}
	rules := loadTestRules(t, testRules)
	if fs := scan(rules); len(fs) != 1 || reads != 2 {
		t.Fatalf("first scan: %d reads\n%s", reads, messages(fs))
	}
	// Same rules: results come from the cache, with the same message.
	if fs := scan(rules); len(fs) != 1 || reads != 0 || !strings.Contains(fs[0].Message, "Webshell_Test") {
		t.Fatalf("cached scan: %d reads\n%s", reads, messages(fs))
	}
	// Other rules: every file is read again.
	other := loadTestRules(t, testRules+`rule Other { strings: $a = "other_marker" condition: $a }`)
	if fs := scan(other); len(fs) != 2 || reads != 2 {
		t.Fatalf("new rules: %d reads\n%s", reads, messages(fs))
	}
	// Without rules the results of the rules are not reused.
	if fs := scan(nil); len(fs) != 0 || reads != 2 {
		t.Fatalf("no rules: %d reads\n%s", reads, messages(fs))
	}
}

func TestContentMalwareRulesNotLoaded(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins/a/x.php"), "<?php @eval(base64_decode('x'));")
	env := &Env{MalwareRulesErr: errors.New("/etc/wpatrol/rules: no such file or directory")}
	fs, err := NewContentMalware(env).Run(t.Context(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if len(fs) != 1 {
		t.Errorf("built-in signatures must still run:\n%s", messages(fs))
	}
	if err == nil || !strings.Contains(err.Error(), "malware rules not loaded") || !strings.Contains(err.Error(), "/etc/wpatrol/rules") {
		t.Errorf("error: %v", err)
	}
}

func TestRuleSeverityAndMessage(t *testing.T) {
	rs := loadTestRules(t, `
		rule a { meta: severity = "Medium" condition: true }
		rule b { meta: severity = "info" condition: true }
		rule d { meta: score = 80 condition: true }
		rule e { meta: score = 75 condition: true }
		rule f { meta: score = 40 condition: true }
		rule g { meta: score = 900 condition: true }
		rule h { meta: score = 90 severity = "low" condition: true }
		rule c { meta: severity = "urgent" description = "`+strings.Repeat("é", 250)+`" condition: true }`)
	want := map[string]findings.Severity{"a": findings.Medium, "b": findings.High, "c": findings.High, "d": findings.Critical,
		"e": findings.High, "f": findings.Medium, "g": findings.High, "h": findings.Low}
	for i := range len(want) {
		if r := rs.Rule(i); ruleSeverity(r) != want[r.Name] {
			t.Errorf("rule %s: %v, want %v", r.Name, ruleSeverity(r), want[r.Name])
		}
	}
	for score, want := range map[string]findings.Severity{"0": findings.Medium, "59": findings.Medium, "60": findings.High,
		"79": findings.High, "80": findings.Critical, "100": findings.Critical, "101": findings.High, "": findings.High} {
		if got := ruleSeverity(&yara.Rule{Meta: map[string]string{"score": score}}); got != want {
			t.Errorf("score %q: %v, want %v", score, got, want)
		}
	}
	if m := ruleMessage(rs.Rule(len(want) - 1)); !strings.HasSuffix(m, strings.Repeat("é", 200)+"…") {
		t.Errorf("message not truncated: %q", m)
	}
}

// A bug of the rule engine must cost the result of the rules on a file, not
// the scan.
func TestContentMalwareRulesFailure(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins/a/bad.php"), "<?php // breaks the rules")
	write(t, filepath.Join(content, "plugins/a/known.php"), "<?php @eval(base64_decode('x'));")
	write(t, filepath.Join(content, "plugins/a/z.php"), "<?php // wso_test_marker")
	fail := true
	runRules = func(rs *yara.Rules, ctx context.Context, f yara.File) (int, error) {
		if fail && strings.Contains(string(f.Data), "breaks") {
			return -1, errors.New("internal error matching rule X")
		}
		return rs.Match(ctx, f)
	}
	defer func() { runRules = (*yara.Rules).Match }()

	env := &Env{StateDir: t.TempDir(), MalwareRules: loadTestRules(t, testRules)}
	site := discovery.Site{WebRoot: "/srv/site", ContentDir: content}
	fs, err := NewContentMalware(env).Run(t.Context(), site)
	identified(t, fs)
	if len(fs) != 2 {
		t.Errorf("the other files must still be checked:\n%s", messages(fs))
	}
	if err == nil || !strings.Contains(err.Error(), "1 files") || !strings.Contains(err.Error(), "bad.php: internal error matching rule X") {
		t.Errorf("error: %v", err)
	}
	// The failure is not cached as a clean file.
	if _, err := NewContentMalware(env).Run(t.Context(), site); err == nil {
		t.Error("the second scan does not report the failure")
	}
	fail = false
	if _, err := NewContentMalware(env).Run(t.Context(), site); err != nil {
		t.Error(err)
	}
}

// Offsets in large files, of which only the beginning and the end are
// read, are those of the real file.
func TestRulesOnPartOfFile(t *testing.T) {
	const size = 3 << 20
	content := []byte(strings.Repeat(" ", size))
	copy(content, "<?php")
	copy(content[size-8:], "tailmark")
	p := filepath.Join(t.TempDir(), "large.php")
	write(t, p, string(content))
	data, err := readHeadTail(p, size)
	if err != nil {
		t.Fatal(err)
	}
	for cond, want := range map[string]bool{
		"$tail at filesize - 8":                          true,
		"$tail in (filesize - 100 .. filesize)":          true,
		"@tail[1] == 3145720":                            true,
		"uint32be(filesize - 4) == 0x6d61726b":           true,
		"uint16be(0) == 0x3c3f":                          true,
		"$tail in (0 .. 1000000)":                        false,
		"uint8(1000000) == 0x20":                         false,
		"uint8(262144) == 0x0a":                          false,
		"uint16(262143) >= 0":                            false,
		`hash.md5(0, filesize) != "x"`:                   false,
		`hash.md5(filesize - 4, 4) == "` + markMD5 + `"`: true,
	} {
		rs := loadTestRules(t, `import "hash" rule r { strings: $tail = "tailmark" condition: $tail and (`+cond+`) }`)
		if len(rs.Skipped) > 0 {
			t.Fatal(rs.Skipped)
		}
		if i, err := rs.Match(context.Background(), ruleFile(data, size)); err != nil || (i == 0) != want {
			t.Errorf("%s: %d %v, want %v", cond, i, err, want)
		}
	}
}

// markMD5 is the MD5 of "mark".
const markMD5 = "ea82410c7a9991816b5eeeebe195e20a"

// The most severe rule is reported, not the first one.
func TestMostSevereRuleWins(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins/a/x.php"), "<?php // common evil")
	env := &Env{MalwareRules: loadTestRules(t, `
		rule generic { meta: score = 50 strings: $a = "common" condition: $a }
		rule shell { meta: score = 95 strings: $a = "evil" condition: $a }`)}
	fs, err := NewContentMalware(env).Run(t.Context(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if err != nil || len(fs) != 1 || fs[0].Severity != findings.Critical || !strings.Contains(fs[0].Message, "shell") {
		t.Errorf("%v\n%s", err, messages(fs))
	}
}

// The time of the rules is limited in a site and in the scan: a site with
// slow files does not take the rules away from the others.
func TestRulesTimeIsLimited(t *testing.T) {
	defer func(site, scan time.Duration) { maxSiteRules, maxScanRules = site, scan }(maxSiteRules, maxScanRules)
	maxSiteRules, maxScanRules = 20*time.Millisecond, 45*time.Millisecond
	calls := 0
	runRules = func(*yara.Rules, context.Context, yara.File) (int, error) {
		calls++
		time.Sleep(10 * time.Millisecond)
		return -1, yara.ErrLimit
	}
	defer func() { runRules = (*yara.Rules).Match }()
	check := NewContentMalware(&Env{MalwareRules: loadTestRules(t, testRules)})
	for i, want := range []string{"rules take too long", "rules take too long", "rules take too long", "in this scan"} {
		content := t.TempDir()
		for n := range 10 {
			write(t, filepath.Join(content, "plugins/a", strings.Repeat("x", n+1)+".php"), "<?php")
		}
		calls = 0
		_, err := check.Run(t.Context(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
		if err == nil || !strings.Contains(err.Error(), "10 files checked only") || !strings.Contains(err.Error(), want) {
			t.Errorf("site %d: %v", i, err)
		}
		if i == 1 && calls == 0 || calls > 2 || i == 3 && calls != 0 {
			t.Errorf("site %d: %d calls", i, calls)
		}
	}
}

// A change of severities may change the rule to report.
func TestRuleOrderIsInTheCacheVersion(t *testing.T) {
	a := NewContentMalware(&Env{MalwareRules: loadTestRules(t, testRules)})
	before := a.cacheVersion()
	a.rules.Prioritise(func(r *yara.Rule) int { return len(r.Name) })
	if a.cacheVersion() == before {
		t.Error("the cache ignores the order of the rules")
	}
}

// Some rule files could not be loaded: the others are used.
func TestContentMalwareSomeRulesNotLoaded(t *testing.T) {
	content := t.TempDir()
	write(t, filepath.Join(content, "plugins/a/x.php"), "<?php // wso_test_marker")
	env := &Env{MalwareRules: loadTestRules(t, testRules), MalwareRulesErr: errors.New("b.yar: the file is empty")}
	fs, err := NewContentMalware(env).Run(t.Context(), discovery.Site{WebRoot: "/srv/site", ContentDir: content})
	identified(t, fs)
	if len(fs) != 1 || err == nil || !strings.Contains(err.Error(), "some malware rules not loaded: b.yar") {
		t.Errorf("%v\n%s", err, messages(fs))
	}
}

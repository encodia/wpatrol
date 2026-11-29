package checks

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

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
	p := filepath.Join(t.TempDir(), "test.yar")
	write(t, p, src)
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
		rule c { meta: severity = "urgent" description = "`+strings.Repeat("é", 250)+`" condition: true }`)
	if s := ruleSeverity(rs.Rule(0)); s != findings.Medium {
		t.Errorf("a: %v", s)
	}
	for _, i := range []int{1, 2} {
		if s := ruleSeverity(rs.Rule(i)); s != findings.High {
			t.Errorf("rule %d: %v", i, s)
		}
	}
	if m := ruleMessage(rs.Rule(2)); !strings.HasSuffix(m, strings.Repeat("é", 200)+"…") {
		t.Errorf("message not truncated: %q", m)
	}
}

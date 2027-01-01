package checks

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/vulns"
)

// badTitle matches paths, addresses and missing or extra values.
var badTitle = regexp.MustCompile(`(^|[\s"])/|://|%`)

// identified fails when a finding has no key or texts, or when two have the same
// identity: the second would never be notified.
func identified(t *testing.T, fs []findings.Finding) {
	t.Helper()
	seen := map[string]string{}
	for _, f := range fs {
		if f.Key == "" {
			t.Errorf("%s: no key for %q", f.Check, f.Message)
		}
		if f.Title == "" || f.Reason == "" || f.Fix == "" {
			t.Errorf("%s: title %q, reason %q, fix %q for %q", f.Check, f.Title, f.Reason, f.Fix, f.Message)
		}
		if badTitle.MatchString(f.Title) || len([]rune(f.Title)) > 120 {
			t.Errorf("%s: title %q", f.Check, f.Title)
		}
		if other, ok := seen[f.Identity()]; ok {
			t.Errorf("%s: same identity for %q and %q", f.Check, other, f.Message)
		}
		seen[f.Identity()] = f.Message
	}
}

// Every finding in the code comes from a kind, and every kind has its
// texts: also in the checks that need a database, which the other tests do
// not run.
func TestEveryFindingHasAKind(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	kinds, found := 0, 0
	incomplete := map[string]bool{} // kinds whose title needs a value
	source := ""
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if name != "kinds.go" {
			source += string(data)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, data, 0)
		if err != nil {
			t.Fatal(err)
		}
		fromKind := map[ast.Node]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "of" && len(n.Args) == 1 {
					fromKind[n.Args[0]] = true
				}
			case *ast.ValueSpec:
				if len(n.Values) != 1 {
					return true
				}
				if fields := literal(n.Values[0], "kind"); fields != nil {
					if title, ok := fields["title"].(*ast.BasicLit); ok && strings.Contains(title.Value, "%") {
						incomplete[n.Names[0].Name] = true
					}
				}
			case *ast.CompositeLit:
				if fields := literal(n, "Finding"); fields["Message"] != nil {
					found++
					if !fromKind[n] {
						t.Errorf("%s: a finding without a kind", fset.Position(n.Pos()))
					}
				}
				if fields := literal(n, "kind"); len(fields) > 0 {
					kinds++
					if fields["title"] == nil {
						t.Errorf("%s: a kind without a title", fset.Position(n.Pos()))
					}
				}
			}
			return true
		})
	}
	if found < 10 || kinds < 80 || len(incomplete) < 20 {
		t.Errorf("only %d findings, %d kinds and %d incomplete titles found in the code", found, kinds, len(incomplete))
	}
	for name := range incomplete {
		for _, line := range regexp.MustCompile(`.*\b`+name+`\b.*`).FindAllString(source, -1) {
			if !passedOn[name] && !strings.Contains(line, ".about(") && !strings.Contains(line, ".named(") {
				t.Errorf("the title of %s is used without its value: %s", name, strings.TrimSpace(line))
			}
		}
	}
}

// passedOn are the kinds completed by the function that receives them.
var passedOn = map[string]bool{
	"openDirectory": true, "openPHP": true, "openFile": true, // listFinding
	"pluginClosed": true, "pluginOld": true, // addSoftware
	"fileModified": true, "fileAdded": true, "fileChanged": true, "fileNew": true, // report
	"malwareFile": true, "malwareRule": true, // describe
}

// literal returns the fields of a composite literal of a type, nil for
// anything else.
func literal(e ast.Node, typeName string) map[string]ast.Expr {
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	switch typ := lit.Type.(type) {
	case *ast.SelectorExpr:
		if typ.Sel.Name != typeName {
			return nil
		}
	case *ast.Ident:
		if typ.Name != typeName {
			return nil
		}
	default:
		return nil
	}
	fields := map[string]ast.Expr{}
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			fields[kv.Key.(*ast.Ident).Name] = kv.Value
		}
	}
	return fields
}

// What changes while a problem stays the same does not change its identity.
func TestIdentityIgnoresSizesAndCounts(t *testing.T) {
	root := t.TempDir()
	site := classicSite(root)
	dump := filepath.Join(root, "backup.sql")
	identity := func(content string) (string, string) {
		t.Helper()
		write(t, dump, content)
		fs, err := SensitiveFiles{}.Run(context.Background(), site)
		if err != nil || len(fs) != 1 {
			t.Fatalf("%v, %v", fs, err)
		}
		return fs[0].Identity(), fs[0].Message
	}
	id1, msg1 := identity("-- MySQL dump")
	id2, msg2 := identity("-- MySQL dump" + strings.Repeat("x", 5000))
	if msg1 == msg2 {
		t.Fatal("the size should be in the message")
	}
	if id1 != id2 {
		t.Error("a dump that grows is another problem")
	}
	if err := os.Remove(dump); err != nil {
		t.Fatal(err)
	}

	sw := vulns.Software{Kind: "plugin", Slug: "shop", Name: "Shop", Version: "1.0", Path: "/p/shop"}
	one, _ := describeVulns(sw, []vulns.Vuln{{Title: "a", Score: 7}})
	two, _ := describeVulns(sw, []vulns.Vuln{{Title: "a", Score: 7}, {Title: "b", Score: 8}})
	if one.Message == two.Message || one.Identity() != two.Identity() {
		t.Errorf("one more vulnerability: %q, %q", one.Message, two.Message)
	}
}

// One more infected file counts, also past the ones listed.
func TestMoreKind(t *testing.T) {
	if moreKind("uploads-php", "more", "t", 3).key == moreKind("uploads-php", "more", "t", 4).key {
		t.Error("signs of a compromise: the count must matter")
	}
	if moreKind("sensitive-files", "more", "t", 3).key != moreKind("sensitive-files", "more", "t", 4).key {
		t.Error("other findings: the count must not matter")
	}
}

// A new directive in an .htaccess file already reported is a new problem.
func TestHtaccessIdentity(t *testing.T) {
	root := t.TempDir()
	site := classicSite(root)
	write(t, filepath.Join(root, "wp-content", "index.php"), "<?php")
	identity := func(content string) string {
		t.Helper()
		write(t, filepath.Join(root, ".htaccess"), content)
		fs, err := NewContentMalware(nil).Run(context.Background(), site)
		if err != nil || len(fs) != 1 {
			t.Fatalf("%v, %v", fs, err)
		}
		identified(t, fs)
		if strings.Contains(fs[0].Reason, "nginx") || !strings.Contains(fs[0].Reason, "running).") {
			t.Errorf("reason: %s", fs[0].Reason)
		}
		return fs[0].Identity()
	}
	prepend, appended := "php_value auto_prepend_file /tmp/a.php\n", "php_value auto_append_file /tmp/b.php\n"
	one := identity(prepend)
	if identity("# a comment\n"+prepend) != one {
		t.Error("the same directive is another problem")
	}
	if identity(prepend+appended) == one {
		t.Error("a new directive goes unnoticed")
	}
}

// Commands are copied into a root shell, and attackers choose file names.
func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/shop/wp-config.php": "/srv/shop/wp-config.php",
		"/srv/my shop/a.php":      "'/srv/my shop/a.php'",
		"/srv/$(reboot).php":      "'/srv/$(reboot).php'",
		"/srv/a';reboot;'.php":    `'/srv/a'\'';reboot;'\''.php'`,
		"/srv/a\nreboot":          "",
		"/srv/a\u202e.php":        "",
		"/srv/\xff.php":           "",
		"--reference=x":           "",
		"":                        "",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	if k := openPHP.named("/srv/a\nb.php").run("chmod 644", "/srv/a\nb.php"); k.command != "" || k.title != "Restrict access to ab.php" {
		t.Errorf("a name that cannot be shown: %+v", k)
	}
	if got := approveFix("shop; reboot", "x"); !strings.Contains(got, "approve 'shop; reboot'.") {
		t.Errorf("approve: %s", got)
	}
}

func TestVulnerabilityDetails(t *testing.T) {
	sw := vulns.Software{Kind: "plugin", Slug: "shop", Name: "Shop https://evil.example", Version: "1.0", Path: "/p/shop"}
	fixed := vulns.Vuln{ID: "a", Title: "Shop < 2.4.1 - RCE", CVE: "CVE-2026-1", Score: 9.8, Patched: []string{"2.4.1"}}
	other := vulns.Vuln{ID: "b", Title: "Shop - XSS", Score: 5}
	f, _ := describeVulns(sw, []vulns.Vuln{fixed})
	identified(t, []findings.Finding{f})
	if f.Title != "Update Shop https:evil.example to 2.4.1" || f.URL != fixed.URL() || f.CVE != "CVE-2026-1" || f.CVSS != 9.8 ||
		f.Component != "plugin/shop" || f.Installed != "1.0" || f.FixedIn != "2.4.1" {
		t.Errorf("fixed: %+v", f)
	}
	f, _ = describeVulns(sw, []vulns.Vuln{fixed, other})
	identified(t, []findings.Finding{f})
	if f.FixedIn != "" || !strings.HasPrefix(f.Title, "Remove or replace") || f.CVE != "CVE-2026-1" {
		t.Errorf("one without a fix: %+v", f)
	}
}

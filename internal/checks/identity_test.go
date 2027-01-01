package checks

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/vulns"
)

// identified fails when a finding has no key, or when two have the same
// identity: the second would never be notified.
func identified(t *testing.T, fs []findings.Finding) {
	t.Helper()
	seen := map[string]string{}
	for _, f := range fs {
		if f.Key == "" {
			t.Errorf("%s: no key for %q", f.Check, f.Message)
		}
		if other, ok := seen[f.Identity()]; ok {
			t.Errorf("%s: same identity for %q and %q", f.Check, other, f.Message)
		}
		seen[f.Identity()] = f.Message
	}
}

// Every finding written in the code has a key, also those of the checks
// that need a database, which the other tests do not run.
func TestFindingsHaveAKey(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if sel, ok := lit.Type.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Finding" {
				return true
			}
			fields := map[string]bool{}
			for _, e := range lit.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					fields[kv.Key.(*ast.Ident).Name] = true
				}
			}
			// Without a message it is the base of other findings.
			if fields["Message"] {
				found++
				if !fields["Key"] {
					t.Errorf("%s: a finding without a Key", fset.Position(lit.Pos()))
				}
			}
			return true
		})
	}
	if found < 10 {
		t.Errorf("only %d findings found in the code", found)
	}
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
func TestMoreKey(t *testing.T) {
	if moreKey("uploads-php", "more", 3) == moreKey("uploads-php", "more", 4) {
		t.Error("signs of a compromise: the count must matter")
	}
	if moreKey("sensitive-files", "more", 3) != moreKey("sensitive-files", "more", 4) {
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

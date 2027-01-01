package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func permSite(t *testing.T, home string, homeMode os.FileMode, owner, name string) discovery.Site {
	t.Helper()
	root := filepath.Join(home, "webapps", "site")
	write(t, filepath.Join(root, "wp-config.php"), "<?php define('DB_PASSWORD', 'x');")
	write(t, filepath.Join(root, "wp-content", "plugins", "p", "p.php"), "<?php")
	os.Chmod(filepath.Join(root, "wp-config.php"), 0o644)
	os.Chmod(home, homeMode)
	t.Cleanup(func() { os.Chmod(home, 0o755) })
	return discovery.Site{Name: name, Owner: owner, WebRoot: root, CoreDir: root, ProjectRoot: root,
		ContentDir: filepath.Join(root, "wp-content"), ConfigFiles: []string{filepath.Join(root, "wp-config.php")}}
}

func TestPermissions(t *testing.T) {
	base := t.TempDir()
	// t.TempDir creates directories only their owner can enter.
	os.Chmod(base, 0o755)
	os.Chmod(filepath.Dir(base), 0o755)
	open := permSite(t, filepath.Join(base, "bob"), 0o711, "bob", "shop")       // others can enter the home
	closed := permSite(t, filepath.Join(base, "alice"), 0o750, "alice", "blog") // they cannot
	other := permSite(t, filepath.Join(base, "bob2"), 0o750, "bob", "landing")  // same user as the shop
	os.Chmod(filepath.Join(open.ContentDir, "plugins", "p"), 0o777)
	os.Chmod(filepath.Join(open.ContentDir, "plugins", "p", "p.php"), 0o666)

	c := &Permissions{}
	c.UseSites([]discovery.Site{open, closed, other})
	run := func(s discovery.Site) string {
		fs, err := c.Run(context.Background(), s)
		identified(t, fs)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, f := range fs {
			b.WriteString(f.Severity.String() + " " + f.Message + "\n")
		}
		return b.String()
	}

	got := run(open)
	for _, want := range []string{
		"high wp-config.php (permissions 0644) can be read by every user of the server, and so by the other sites",
		"high directory writable by every user of the server",
		"high PHP file writable by every user of the server",
		"low runs as system user bob like 1 other site(s) (landing)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// (Every test file belongs to the same group, which the fake users
	// share: only the "every user" case is checked here.)
	if got := run(closed); strings.Contains(got, "every user") {
		t.Errorf("a home others cannot enter protects the configuration:\n%s", got)
	}

	// One user only: the readable configuration is a lesser problem.
	single := &Permissions{}
	single.UseSites([]discovery.Site{open})
	fs, _ := single.Run(context.Background(), open)
	identified(t, fs)
	if len(fs) == 0 || fs[0].Severity != findings.Medium || !strings.Contains(fs[0].Message, "wp-config.php") {
		t.Errorf("single user: %+v", fs)
	}
}

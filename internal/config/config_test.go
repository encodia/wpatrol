package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/findings"
)

func writeConfig(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFullConfig(t *testing.T) {
	p := writeConfig(t, `
server_name: web-01
discovery:
  roots: [/home]
  exclude: [/home/backup]
notify:
  min_severity: high
  report_unchecked: false
  discord:
    webhook_url: https://discord.com/api/webhooks/1/abc
  email:
    host: smtp.example.com
    security: tls
    username: u
    password: p
    from: wpatrol@example.com
    to: [erik@example.com]
`, 0o600)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "web-01" || cfg.MinSeverity() != findings.High || *cfg.Notify.ReportUnchecked {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.Notify.Email.Port != 465 {
		t.Errorf("tls should default to port 465, got %d", cfg.Notify.Email.Port)
	}
	if got := strings.Join(cfg.Channels(), ","); got != "discord,email" {
		t.Errorf("channels = %s", got)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings)
	}
}

// asRoot and asUser fix the mode, which otherwise depends on who runs the
// tests (CI does not run as root).
func asRoot(t *testing.T) {
	t.Helper()
	saved := UserMode
	UserMode = func() bool { return false }
	t.Cleanup(func() { UserMode = saved })
}

func asUser(t *testing.T) string {
	t.Helper()
	saved := UserMode
	UserMode = func() bool { return true }
	t.Cleanup(func() { UserMode = saved })
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

func TestUserModeDefaults(t *testing.T) {
	home := asUser(t)
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateDir != filepath.Join(home, ".local", "state", "wpatrol") ||
		len(cfg.Discovery.Roots) != 1 || cfg.Discovery.Roots[0] != home {
		t.Errorf("user defaults: state %s, roots %v", cfg.StateDir, cfg.Discovery.Roots)
	}
	// The file in ~/.config is read.
	path := filepath.Join(home, ".config", "wpatrol", "config.yaml")
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte("discovery:\n  roots: [/home/me/sites]\n"), 0o600)
	if cfg, err = Load(""); err != nil || cfg.Path != path || cfg.Discovery.Roots[0] != "/home/me/sites" {
		t.Errorf("user config: %+v, %v", cfg, err)
	}
	ex := Example()
	if !strings.Contains(ex, path) || !strings.Contains(ex, "roots: ["+home+"]") {
		t.Errorf("example for a user:\n%s", ex)
	}
	if _, err := Load(writeConfig(t, ex, 0o600)); err != nil {
		t.Errorf("user example invalid: %v", err)
	}
}

func TestDefaultsWithoutFile(t *testing.T) {
	asRoot(t)
	cfg, err := Load("")
	if err != nil && !strings.Contains(err.Error(), DefaultPath) {
		t.Fatal(err)
	}
	if err == nil && cfg.Path == "" {
		if cfg.Notify.MinSeverity != "info" || cfg.LevelNumber() != 3 || cfg.StateDir != DefaultStateDir || !*cfg.Notify.ReportUnchecked {
			t.Errorf("unexpected defaults: %+v", cfg)
		}
	}
}

func TestEmptyFile(t *testing.T) {
	cfg, err := Load(writeConfig(t, "", 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notify.Email != nil || cfg.Notify.Discord != nil {
		t.Errorf("expected no channels: %+v", cfg.Notify)
	}
}

func TestExplicitMissingFileFails(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("expected an error")
	}
}

func TestInvalidConfigs(t *testing.T) {
	cases := map[string]string{
		"unknown key":      "notifyy: {}",
		"bad severity":     "notify: {min_severity: urgent}",
		"http webhook":     "notify: {discord: {webhook_url: 'http://discord.com/x'}}",
		"email incomplete": "notify: {email: {host: smtp.example.com}}",
		"bad security":     "notify: {email: {host: h, from: f, to: [t], security: ssl}}",
		"plain password":   "notify: {email: {host: h, from: f, to: [t], security: none, password: p}}",
		"ses incomplete":   "notify: {ses: {region: eu-south-1}}",
		"ses half keys":    "notify: {ses: {region: r, from: f, to: [t], access_key_id: AKIA}}",
		"bad summary":      "notify: {summary: monthly}",
		"bad summary day":  "notify: {summary_day: lunedi}",
		"relative rules":   "malware_rules: {paths: [rules]}",
		"bad disable":      "malware_rules: {paths: [/etc/wpatrol/rules], disable: ['SUSP_[']}",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, content, 0o600)); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestWorldReadableSecretsWarn(t *testing.T) {
	p := writeConfig(t, "notify: {discord: {webhook_url: 'https://discord.com/api/webhooks/1/x'}}", 0o644)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 1 {
		t.Errorf("expected a permission warning, got %v", cfg.Warnings)
	}
}

func TestExampleIsValid(t *testing.T) {
	asRoot(t)
	if _, err := Load(writeConfig(t, Example(), 0o600)); err != nil {
		t.Errorf("the example configuration does not load: %v", err)
	}
}

func TestSESWithInstanceRole(t *testing.T) {
	cfg, err := Load(writeConfig(t, "notify: {ses: {region: eu-south-1, from: a@b.it, to: [c@d.it]}}", 0o644))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Channels(), ","); got != "ses" {
		t.Errorf("channels = %s", got)
	}
	// No secret in the file: no permission warning.
	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings)
	}
}

func TestIgnorePatterns(t *testing.T) {
	cfg, err := Load(writeConfig(t, "ignore: ['wp-content/uploads/cache/**', '/home/a/x.php']", 0o600))
	if err != nil || len(cfg.Ignore) != 2 {
		t.Fatalf("cfg %+v, err %v", cfg, err)
	}
	if _, err := Load(writeConfig(t, "ignore: ['uploads/[abc']", 0o600)); err == nil {
		t.Error("expected an error for an invalid pattern")
	}
}

func TestMalwareRules(t *testing.T) {
	cfg, err := Load(writeConfig(t, "malware_rules: {paths: [/etc/wpatrol/rules, /opt/forge.yar], disable: [SUSP_*, ObfuscatedPhp]}", 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MalwareRules.Enabled() || len(cfg.MalwareRules.Paths) != 2 || len(cfg.MalwareRules.Disable) != 2 {
		t.Errorf("malware rules: %+v", cfg.MalwareRules)
	}
	if cfg, _ := Load(writeConfig(t, "", 0o600)); cfg.MalwareRules.Enabled() {
		t.Error("rules on by default")
	}
}

func TestSummaryDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, "notify: {summary: Daily, summary_day: Friday}", 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notify.Summary != "daily" || cfg.SummaryWeekday() != time.Friday || !*cfg.Notify.UpdateCheck {
		t.Errorf("unexpected: %+v", cfg.Notify)
	}
	cfg, _ = Load(writeConfig(t, "", 0o600))
	if cfg.Notify.Summary != "weekly" || cfg.SummaryWeekday() != time.Monday {
		t.Errorf("unexpected defaults: %+v", cfg.Notify)
	}
}

func TestHTTPConnectTo(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1": true, "::1": true, "web-01.internal": true, "127.0.0.1:443": false, "http://x": false} {
		c := &Config{HTTP: HTTP{Enabled: true, ConnectTo: addr}}
		c.applyDefaults()
		if err := c.validate(); (err == nil) != ok {
			t.Errorf("connect_to %q: %v", addr, err)
		}
	}
}

func TestEventsFile(t *testing.T) {
	for file, ok := range map[string]bool{"": true, "/var/log/wpatrol/events.json": true, "events.json": false} {
		c := &Config{Events: Events{File: file}}
		c.applyDefaults()
		if err := c.validate(); (err == nil) != ok {
			t.Errorf("events.file %q: %v", file, err)
		}
	}
}

func TestSkipValidation(t *testing.T) {
	cases := []struct {
		skip Skip
		ok   bool
	}{
		{Skip{Check: "admin-users", Sites: []string{"shop", "/home/acme/webapps/legacy"}}, true},
		{Skip{Check: "admin-user", Sites: []string{"shop"}}, false},
		{Skip{Check: "database"}, false},
		{Skip{Check: "database", Sites: []string{" "}}, false},
	}
	for _, c := range cases {
		cfg := &Config{Skip: []Skip{c.skip}}
		cfg.applyDefaults()
		if err := cfg.validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.skip, err)
		}
	}
}

func TestLevel(t *testing.T) {
	for level, want := range map[string]int{"": 3, "1": 1, "5": 5, "max": 5, "MAX": 5, "0": -1, "6": -1, "high": -1} {
		c := &Config{Level: level}
		c.applyDefaults()
		err := c.validate()
		if want < 0 {
			if err == nil {
				t.Errorf("level %q accepted", level)
			}
			continue
		}
		if err != nil || c.LevelNumber() != want {
			t.Errorf("level %q: %d, %v", level, c.LevelNumber(), err)
		}
	}
}

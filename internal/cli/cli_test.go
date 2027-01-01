package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestSitesJSON(t *testing.T) {
	root := t.TempDir()
	core := filepath.Join(root, "site")
	for _, p := range []string{"wp-includes", "wp-content/plugins", "wp-content/themes"} {
		if err := os.MkdirAll(filepath.Join(core, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"wp-includes/version.php": "<?php $wp_version = '6.8.3';",
		"wp-settings.php":         "<?php",
		"wp-config.php":           "<?php",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(core, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out, err := run(t, "sites", "--root", root, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res discovery.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(res.Sites) != 1 || res.Sites[0].Version != "6.8.3" {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestUnknownFlagFails(t *testing.T) {
	if _, err := run(t, "sites", "--nope"); err == nil {
		t.Error("expected an error for an unknown flag")
	}
}

func TestColorModes(t *testing.T) {
	root := t.TempDir()
	plain, _ := run(t, "scan", "--root", root, "--color", "never")
	if strings.Contains(plain, "\x1b[") || strings.Contains(plain, "✅") {
		t.Errorf("plain output contains colors or emoji: %q", plain)
	}
	// A bytes.Buffer is not a terminal: auto must stay plain.
	auto, _ := run(t, "scan", "--root", root)
	if strings.Contains(auto, "\x1b[") {
		t.Errorf("auto mode colored non-terminal output: %q", auto)
	}
	colored, _ := run(t, "scan", "--root", root, "--color", "always")
	if !strings.Contains(colored, "\x1b[") || !strings.Contains(colored, "✅") {
		t.Errorf("colored output lacks colors or emoji: %q", colored)
	}
	if _, err := run(t, "scan", "--color", "bogus"); err == nil {
		t.Error("expected an error for an invalid --color value")
	}
}

// The tests run as root or not depending on the machine (CI does not run as
// root): they use root's defaults.
func TestMain(m *testing.M) {
	config.UserMode = func() bool { return false }
	os.Exit(m.Run())
}

func TestScanOutputFileAndSchedule(t *testing.T) {
	out := filepath.Join(t.TempDir(), "last-scan.txt")
	cfg := filepath.Join(t.TempDir(), "config.yaml") // no channels
	os.WriteFile(cfg, nil, 0o600)
	// Not due: nothing runs and the file of the last scan is kept.
	os.WriteFile(out, []byte("previous scan"), 0o600)
	if _, err := run(t, "scan", "--root", t.TempDir(), "--scheduled", "03:00@Mars/Base", "--output-file", out); err == nil {
		t.Error("an invalid time zone must be an error")
	}
	notNow := time.Now().Add(-2 * time.Hour).UTC().Format("15:04")
	if _, err := run(t, "scan", "--root", t.TempDir(), "--scheduled", notNow+"@UTC", "--output-file", out); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(out); string(data) != "previous scan" {
		t.Errorf("file changed by a scan that did not run: %q", data)
	}
	// Due: the output goes to the file, errors too.
	now := time.Now().UTC().Format("15:04")
	run(t, "scan", "--config", cfg, "--root", t.TempDir(), "--notify", "--scheduled", now+"@UTC", "--output-file", out)
	if data, _ := os.ReadFile(out); !strings.Contains(string(data), "error: --notify: no notification channel") {
		t.Errorf("error not written to the file: %q", data)
	}
}

func TestConfigCheckMalwareRules(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.yar")
	src := `rule Shell { strings: $a = "c99" condition: $a }
rule SUSP_x { condition: true }
rule Loop { strings: $a = "a" condition: for any i in (1..#a): (@a[i] < 10) }`
	if err := os.WriteFile(rules, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	write := func(content string) {
		if err := os.WriteFile(cfgFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("malware_rules: {paths: [" + rules + "], disable: [SUSP_*, NOPE]}")
	out, err := run(t, "config", "check", "--config", cfgFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"1 rules from 1 files, 1 disabled, 1 skipped", "no rule matches NOPE", "Loop", "for loops"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	write("malware_rules: {paths: [" + filepath.Join(dir, "missing") + "]}")
	if out, err := run(t, "config", "check", "--config", cfgFile); err == nil || !strings.Contains(out, "not loaded") {
		t.Errorf("missing rules: %v\n%s", err, out)
	}

	write("")
	if out, _ := run(t, "config", "check", "--config", cfgFile); !strings.Contains(out, "malware rules: off") {
		t.Errorf("no rules:\n%s", out)
	}
}

// The rules of the configuration reach the scan, with what is missing.
func TestScanMalwareRules(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "www", "site")
	rules := filepath.Join(dir, "rules")
	for name, src := range map[string]string{
		"www/site/wp-config.php":                 "<?php\n$table_prefix = 'wp_';\nrequire_once ABSPATH . 'wp-settings.php';",
		"www/site/wp-load.php":                   "<?php",
		"www/site/wp-settings.php":               "<?php",
		"www/site/wp-includes/version.php":       "<?php\n$wp_version = '7.2';",
		"www/site/wp-content/plugins/shop/x.php": "<?php // scan_test_marker",
		"rules/a.yar":                            `rule Scan_Test { strings: $a = "scan_test_marker" condition: $a } rule Loop { condition: pe.x }`,
		"rules/b.yar":                            "",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for p, mode := range map[string]os.FileMode{dir: 0o755, rules: 0o755, filepath.Join(rules, "a.yar"): 0o644, filepath.Join(rules, "b.yar"): 0o644} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(dir, "config.yaml")
	config := fmt.Sprintf("state_dir: %s\nreports: {max_age: 0}\ndiscovery: {roots: [%s]}\nmalware_rules: {paths: [%s], disable: [NOPE]}\n",
		filepath.Join(dir, "state"), filepath.Dir(site), rules)
	if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := run(t, "scan", "--config", cfg, "--level", "max")
	for _, want := range []string{"malware rule (YARA): Scan_Test (a.yar)", "some malware rules not loaded", "b.yar: the file is empty",
		"1 of the malware rules were skipped", "no rule matches NOPE"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestScanHeartbeat(t *testing.T) {
	var beats []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		beats = append(beats, r.URL.Query().Get("status")+": "+r.URL.Query().Get("msg"))
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	// Email to a closed port: nothing to send succeeds, a message fails.
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`
state_dir: %s
reports: {dir: %s}
discovery: {roots: [%s]}
notify:
  update_check: false
  summary: off
  email: {host: 127.0.0.1, port: 1, security: none, from: a@example.com, to: [b@example.com]}
heartbeat:
  url: %s/push?status={status}&msg={message}
`, t.TempDir(), t.TempDir(), t.TempDir(), srv.URL)), 0o600)

	run(t, "scan", "--config", cfg, "--notify")
	run(t, "scan", "--config", cfg, "--notify", "--summary")
	// A partial scan is not the scheduled one: no heartbeat.
	run(t, "scan", "--config", cfg, "--notify", "--root", t.TempDir())

	if len(beats) != 2 || beats[0] != "up: 0 site(s), 0 finding(s)" || !strings.HasPrefix(beats[1], "down: notification failed: ") {
		t.Errorf("unexpected heartbeats:\n%s", strings.Join(beats, "\n"))
	}
}

func TestScanSeverityFlag(t *testing.T) {
	if _, err := run(t, "scan", "--root", t.TempDir(), "--severity", "urgent"); err == nil || !strings.Contains(err.Error(), "--severity") {
		t.Errorf("an unknown severity must be an error: %v", err)
	}
	if _, err := run(t, "scan", "--root", t.TempDir(), "--severity", "critical"); err != nil {
		t.Errorf("valid severity: %v", err)
	}
}

func TestScanSavesReports(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`
state_dir: %s
reports: {dir: %s, max_age: 30d}
discovery: {roots: [%s]}
`, t.TempDir(), dir, t.TempDir())), 0o600)

	if out, err := run(t, "report", "--config", cfg); err == nil || !strings.Contains(err.Error(), "no reports") {
		t.Fatalf("no scan yet: %v\n%s", err, out)
	}
	for i := 0; i < 2; i++ {
		if out, err := run(t, "scan", "--config", cfg); err != nil {
			t.Fatalf("scan: %v\n%s", err, out)
		}
	}
	// A partial scan is not saved.
	run(t, "scan", "--config", cfg, "--root", t.TempDir())
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("expected 2 reports, got %d", len(entries))
	}
	if info, _ := entries[0].Info(); info.Mode().Perm() != 0o600 {
		t.Errorf("report readable by others: %v", info.Mode())
	}
	out, err := run(t, "report", "--config", cfg, "--color", "never")
	if err != nil || !strings.Contains(out, "Checked 0 site(s) at level 3") || !strings.Contains(out, "No findings.") {
		t.Errorf("report: %v\n%s", err, out)
	}
	out, err = run(t, "report", "--config", cfg, "--list", "--color", "never")
	if err != nil || strings.Count(out, "scan-") != 2 || !strings.Contains(out, "no findings") {
		t.Errorf("list: %v\n%s", err, out)
	}
	first := strings.TrimSuffix(entries[0].Name(), ".json")
	if out, err := run(t, "report", "--config", cfg, first, "--json"); err != nil || !strings.Contains(out, `"start"`) {
		t.Errorf("named report as JSON: %v\n%s", err, out)
	}
	if _, err := run(t, "report", "--config", cfg, "scan-1999-01-01T00-00-00"); err == nil {
		t.Error("an unknown report must be an error")
	}
}

func TestConfigCheckShowsReports(t *testing.T) {
	for content, want := range map[string]string{
		"":                           "reports:       " + filepath.Join("/", "var", "log", "wpatrol", "reports") + ", kept 90 days (default: set reports.max_age to change it)",
		"reports: {max_age: 365d}\n": ", kept 365 days\n",
		"reports: {max_age: 0}\n":    "reports:       off (reports.max_age: 0)",
	} {
		cfg := filepath.Join(t.TempDir(), "config.yaml")
		os.WriteFile(cfg, []byte(content), 0o600)
		if out, err := run(t, "config", "check", "--config", cfg); err != nil || !strings.Contains(out, want) {
			t.Errorf("config %q: %v\n%s", content, err, out)
		}
	}
}

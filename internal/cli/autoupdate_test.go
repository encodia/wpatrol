package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/autoupdate"
	"github.com/encodia/wpatrol/internal/version"
)

// scriptRelease is a "binary" that reports its version and accepts any
// configuration unless reject is set.
type scriptRelease struct {
	tag    string
	reject bool
}

func (s scriptRelease) Latest(context.Context) (string, error) { return s.tag, nil }
func (s scriptRelease) Published(context.Context, string) (time.Time, error) {
	return time.Now().Add(-72 * time.Hour), nil
}
func (s scriptRelease) Download(context.Context, string, string, string) ([]byte, error) {
	check := "exit 0"
	if s.reject {
		check = `echo "error: unknown key update2"; exit 1`
	}
	return []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'wpatrol %s (commit x)'; exit 0; fi\n%s\n", s.tag, check)), nil
}

func runAuto(t *testing.T, rel autoupdate.Releases, cfgText string) (bin, out string, err error) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "wpatrol")
	os.WriteFile(bin, []byte("#!/bin/sh\necho 'wpatrol v0.12.2'\n"), 0o755)
	cfg := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfg, []byte(fmt.Sprintf("state_dir: %s\n%s", filepath.Join(dir, "state"), cfgText)), 0o600)

	savedVersion, savedReleases, savedConfig := version.Version, releases, configPath
	t.Cleanup(func() { version.Version, releases, configPath = savedVersion, savedReleases, savedConfig })
	version.Version, configPath = "v0.12.2", cfg
	releases = func() autoupdate.Releases { return rel }

	cmd := &cobra.Command{}
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	err = runAutoUpdate(cmd, bin)
	return bin, buf.String(), err
}

func TestAutoUpdate(t *testing.T) {
	// Off: nothing happens.
	bin, out, err := runAuto(t, scriptRelease{tag: "v0.12.3"}, "")
	if err != nil || !strings.Contains(out, "Automatic updates are off") {
		t.Errorf("off: %v\n%s", err, out)
	}
	if data, _ := os.ReadFile(bin); !strings.Contains(string(data), "v0.12.2") {
		t.Error("off: the binary changed")
	}

	// Patch: installed, after trying it.
	bin, out, err = runAuto(t, scriptRelease{tag: "v0.12.3"}, "update: {auto: patch}\n")
	if err != nil || !strings.Contains(out, "Updated v0.12.2 → v0.12.3") {
		t.Errorf("patch: %v\n%s", err, out)
	}
	if data, _ := os.ReadFile(bin); !strings.Contains(string(data), "v0.12.3") {
		t.Errorf("patch: binary not replaced:\n%s", data)
	}

	// A release that rejects the configuration is not installed.
	bin, out, err = runAuto(t, scriptRelease{tag: "v0.12.3", reject: true}, "update: {auto: patch}\n")
	if err == nil || !strings.Contains(out, "does not accept the configuration: error: unknown key update2") {
		t.Errorf("rejected: %v\n%s", err, out)
	}
	if data, _ := os.ReadFile(bin); !strings.Contains(string(data), "v0.12.2") {
		t.Error("rejected: the binary changed")
	}

	// A minor release with the patch policy waits for a person.
	_, out, err = runAuto(t, scriptRelease{tag: "v0.13.0"}, "update: {auto: patch}\n")
	if err != nil || !strings.Contains(out, "update.auto: patch does not install it") {
		t.Errorf("minor: %v\n%s", err, out)
	}
}

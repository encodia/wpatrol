package schedule

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type calls []string

func (c *calls) run(name string, args ...string) error {
	*c = append(*c, name+" "+strings.Join(args, " "))
	return nil
}

func fakeRoot(t *testing.T, systemd bool) string {
	t.Helper()
	root := t.TempDir()
	if systemd {
		os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)
	}
	os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0o755)
	os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	os.WriteFile(filepath.Join(root, "usr/bin/logger"), nil, 0o755)
	return root
}

func TestValidate(t *testing.T) {
	o := Options{Times: []string{"5:00", " 14:30 "}, Binary: "/usr/local/bin/wpatrol", Timezone: "Europe/Rome"}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	if o.Times[0] != "05:00" || o.Times[1] != "14:30" {
		t.Errorf("times = %v", o.Times)
	}
	bad := []Options{
		{Times: []string{"24:00"}, Binary: "/b"},
		{Times: []string{"5"}, Binary: "/b"},
		{Times: []string{"05:00", "5:00"}, Binary: "/b"},
		{Times: nil, Binary: "/b"},
		{Times: []string{"05:00"}, Binary: "/b", Timezone: "Mars/Olympus"},
		{Times: []string{"05:00"}, Binary: "wpatrol"},
	}
	for _, o := range bad {
		if err := o.Validate(); err == nil {
			t.Errorf("expected an error for %+v", o)
		}
	}
}

func TestInstallSystemd(t *testing.T) {
	root := fakeRoot(t, true)
	os.WriteFile(filepath.Join(root, cronFile), []byte("old"), 0o644)
	var c calls
	res, err := Install(Options{Times: []string{"05:00", "14:00"}, Timezone: "Europe/Rome", Binary: "/usr/local/bin/wpatrol", Root: root, FeedMinute: 7,
		UpdateHour: 4, UpdateMinute: 12}, c.run)
	if err != nil {
		t.Fatal(err)
	}
	if res.Backend != "systemd" || len(res.Files) != 6 {
		t.Errorf("result = %+v", res)
	}
	timer, _ := os.ReadFile(filepath.Join(root, timerFile))
	for _, want := range []string{"OnCalendar=*-*-* 05:00:00 Europe/Rome", "OnCalendar=*-*-* 14:00:00 Europe/Rome", "Persistent=true"} {
		if !strings.Contains(string(timer), want) {
			t.Errorf("timer lacks %q:\n%s", want, timer)
		}
	}
	svc, _ := os.ReadFile(filepath.Join(root, serviceFile))
	if !strings.Contains(string(svc), "MemoryHigh=384M\nMemoryMax=1G\n") {
		t.Errorf("memory limits of the scan:\n%s", svc)
	}
	if !strings.Contains(string(svc), "ExecStart=/usr/local/bin/wpatrol scan --notify --color never") {
		t.Errorf("unexpected service:\n%s", svc)
	}
	if _, err := os.Stat(filepath.Join(root, cronFile)); err == nil {
		t.Error("the old cron entry should be removed")
	}
	feed, _ := os.ReadFile(filepath.Join(root, feedTimerFile))
	feedSvc, _ := os.ReadFile(filepath.Join(root, feedServiceFile))
	if !strings.Contains(string(feed), "OnCalendar=*-*-* *:07:00") || !strings.Contains(string(feedSvc), "ExecStart=/usr/local/bin/wpatrol vulnerabilities update --quiet") ||
		!strings.Contains(string(feedSvc), "ProtectSystem=strict") {
		t.Errorf("feed units:\n%s\n%s", feed, feedSvc)
	}
	// Reinstalling without options keeps the times.
	if times, zone, ok := Current(root); !ok || strings.Join(times, ",") != "05:00,14:00" || zone != "Europe/Rome" {
		t.Errorf("current: %v %q %v", times, zone, ok)
	}
	if !FeedJobInstalled(root, false) {
		t.Error("the feed job should be installed")
	}
	// The update job may write the directory of the binary, and only it.
	upd, _ := os.ReadFile(filepath.Join(root, updateTimerFile))
	updSvc, _ := os.ReadFile(filepath.Join(root, updateServiceFile))
	for _, want := range []string{"ExecStart=/usr/local/bin/wpatrol self-update --auto --color never", "ProtectSystem=strict", "ReadWritePaths=/usr/local/bin\n", "NoNewPrivileges=true"} {
		if !strings.Contains(string(updSvc), want) {
			t.Errorf("update service lacks %q:\n%s", want, updSvc)
		}
	}
	if !strings.Contains(string(upd), "OnCalendar=*-*-* 04:12:00") || !UpdateJobInstalled(root, false) {
		t.Errorf("update timer:\n%s", upd)
	}
	if strings.Contains(string(svc), "ReadWritePaths") {
		t.Error("the scan must not be able to write the binary")
	}
	if strings.Join(c, "; ") != "systemctl daemon-reload; systemctl enable --now wpatrol.timer wpatrol-feed.timer wpatrol-update.timer" {
		t.Errorf("commands = %v", c)
	}

	// An override made with `systemctl edit` goes with the units.
	override := filepath.Join(root, serviceFile+".d", "override.conf")
	os.MkdirAll(filepath.Dir(override), 0o755)
	os.WriteFile(override, []byte("[Service]\nMemoryMax=1500M\n"), 0o644)

	c = nil
	removed, err := Remove(root, c.run)
	if err != nil || len(removed) != 7 {
		t.Fatalf("removed %v, %v", removed, err)
	}
	if len(Installed(root)) != 0 {
		t.Error("files left after remove")
	}
	if _, err := os.Stat(filepath.Dir(override)); err == nil {
		t.Error("the override directory should be removed")
	}
	if strings.Join(c, "; ") != "systemctl disable --now wpatrol.timer; systemctl stop wpatrol.service; systemctl disable --now wpatrol-feed.timer; systemctl stop wpatrol-feed.service; systemctl disable --now wpatrol-update.timer; systemctl stop wpatrol-update.service; systemctl daemon-reload; systemctl reset-failed wpatrol.service wpatrol.timer wpatrol-feed.service wpatrol-feed.timer wpatrol-update.service wpatrol-update.timer" {
		t.Errorf("commands = %v", c)
	}
}

func TestInstallCron(t *testing.T) {
	root := fakeRoot(t, false)
	var c calls
	res, err := Install(Options{Times: []string{"05:00", "14:30"}, Binary: "/usr/local/bin/wpatrol", Root: root}, c.run)
	if err != nil {
		t.Fatal(err)
	}
	if res.Backend != "cron" || len(c) != 0 {
		t.Errorf("result = %+v, commands = %v", res, c)
	}
	cron, _ := os.ReadFile(filepath.Join(root, cronFile))
	for _, want := range []string{"0 5 * * * root nice -n 19 /usr/local/bin/wpatrol scan --notify", "30 14 * * * root", "| /usr/bin/logger -t wpatrol"} {
		if !strings.Contains(string(cron), want) {
			t.Errorf("cron entry lacks %q:\n%s", want, cron)
		}
	}
}

// TestUnitsVerify runs systemd's own validator on the generated units when
// it is available.
func TestUnitsVerify(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not available")
	}
	dir := t.TempDir()
	bin, _ := os.Executable() // any existing executable
	o := Options{Times: []string{"05:00", "14:00"}, Timezone: "Europe/Rome", Binary: bin}
	os.WriteFile(filepath.Join(dir, "wpatrol.service"), []byte(ServiceUnit(o)), 0o644)
	os.WriteFile(filepath.Join(dir, "wpatrol.timer"), []byte(TimerUnit(o)), 0o644)
	os.WriteFile(filepath.Join(dir, "wpatrol-feed.service"), []byte(FeedServiceUnit(o)), 0o644)
	os.WriteFile(filepath.Join(dir, "wpatrol-feed.timer"), []byte(FeedTimerUnit(o)), 0o644)
	out, err := exec.Command(analyze, "verify", "--man=no", filepath.Join(dir, "wpatrol.service"), filepath.Join(dir, "wpatrol.timer"),
		filepath.Join(dir, "wpatrol-feed.service"), filepath.Join(dir, "wpatrol-feed.timer")).CombinedOutput()
	if err != nil {
		t.Errorf("systemd-analyze verify failed: %v\n%s", err, out)
	}
	// The calendar expressions must be understood, time zone included.
	for _, expr := range []string{"*-*-* 05:00:00 Europe/Rome", "*-*-* 14:00:00 Europe/Rome"} {
		if out, err := exec.Command(analyze, "calendar", expr).CombinedOutput(); err != nil {
			t.Errorf("calendar %q: %v\n%s", expr, err, out)
		}
	}
}

// ProtectSystem=strict leaves writable only what the unit names: the state
// directory, the log directory (events, reports) and the directories
// configured elsewhere.
func TestServiceUnitWritableDirectories(t *testing.T) {
	o := Options{Times: []string{"05:00"}, Binary: "/usr/local/bin/wpatrol"}
	svc := ServiceUnit(o)
	for _, want := range []string{"StateDirectory=wpatrol\n", "LogsDirectory=wpatrol\nLogsDirectoryMode=0700\n"} {
		if !strings.Contains(svc, want) {
			t.Errorf("service lacks %q:\n%s", want, svc)
		}
	}
	if strings.Contains(svc, "ReadWritePaths") {
		t.Errorf("no directories configured elsewhere, yet:\n%s", svc)
	}
	o.Writable = []string{"/srv/wpatrol/reports", "/data/events"}
	if svc := ServiceUnit(o); !strings.Contains(svc, "\nReadWritePaths=/srv/wpatrol/reports /data/events\n") {
		t.Errorf("configured directories not writable:\n%s", svc)
	}
}

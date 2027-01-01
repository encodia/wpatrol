package schedule

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withLocal(t *testing.T, zone string) {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	saved, savedNow := time.Local, now
	time.Local = loc
	now = func() time.Time { return time.Date(2026, 11, 9, 12, 0, 0, 0, loc) }
	t.Cleanup(func() { time.Local, now = saved, savedNow })
}

func TestCronSlots(t *testing.T) {
	// Server in UTC, times in Rome: 05:00 is 04:00 UTC in winter, 03:00 in
	// summer; both run, the scan checks which one is right.
	withLocal(t, "UTC")
	slots, gate := cronSlots(Options{Times: []string{"05:00", "14:00"}, Timezone: "Europe/Rome"})
	want := []cronSlot{{0, 3}, {0, 4}, {0, 12}, {0, 13}}
	if len(slots) != len(want) || gate != "05:00,14:00@Europe/Rome" {
		t.Fatalf("slots %v, gate %q", slots, gate)
	}
	for i := range want {
		if slots[i] != want[i] {
			t.Errorf("slot %d = %v, want %v", i, slots[i], want[i])
		}
	}

	// Server already in Rome, or no time zone: plain entries.
	withLocal(t, "Europe/Rome")
	for _, tz := range []string{"Europe/Rome", ""} {
		slots, gate = cronSlots(Options{Times: []string{"05:00", "14:30"}, Timezone: tz})
		if len(slots) != 2 || slots[0] != (cronSlot{0, 5}) || slots[1] != (cronSlot{30, 14}) || gate != "" {
			t.Errorf("tz %q: slots %v, gate %q", tz, slots, gate)
		}
	}
}

func TestDue(t *testing.T) {
	rome, _ := time.LoadLocation("Europe/Rome")
	at := func(month time.Month, h, m int) time.Time { return time.Date(2026, month, 10, h, m, 0, 0, rome).UTC() }
	cases := []struct {
		t    time.Time
		want bool
	}{
		{at(time.January, 5, 0), true},
		{at(time.January, 5, 7), true}, // cron started a little late
		{at(time.January, 4, 0), false},
		{at(time.July, 5, 0), true},
		{at(time.July, 6, 0), false},
		{at(time.July, 14, 29), true},
		{at(time.July, 14, 31), false},
	}
	for _, c := range cases {
		got, err := Due("05:00,14:00@Europe/Rome", c.t)
		if err != nil || got != c.want {
			t.Errorf("%s: due = %v (%v), want %v", c.t.In(rome).Format("Jan 15:04"), got, err, c.want)
		}
	}
	// Just before midnight, run a few minutes after it.
	if got, _ := Due("23:50@UTC", time.Date(2026, 1, 2, 0, 5, 0, 0, time.UTC)); !got {
		t.Error("23:50 must be due at 00:05 of the next day")
	}
	for _, bad := range []string{"05:00", "05:00@Mars/Base", "5am@UTC"} {
		if _, err := Due(bad, time.Now()); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestSystemCronWithTimezone(t *testing.T) {
	withLocal(t, "UTC")
	e := CronEntry(Options{Times: []string{"05:00"}, Timezone: "Europe/Rome", Binary: "/usr/local/bin/wpatrol"}, "")
	for _, want := range []string{
		"0 3 * * * root nice -n 19 /usr/local/bin/wpatrol scan --notify --color never --scheduled 05:00@Europe/Rome",
		"0 4 * * * root",
		"Daily scan at 05:00 (Europe/Rome)",
	} {
		if !strings.Contains(e, want) {
			t.Errorf("cron entry lacks %q:\n%s", want, e)
		}
	}
}

type fakeCrontab struct{ content string }

func (f *fakeCrontab) install(t *testing.T) {
	saved := Crontab
	Crontab.Read = func() (string, error) { return f.content, nil }
	Crontab.Write = func(s string) error { f.content = s; return nil }
	t.Cleanup(func() { Crontab = saved })
}

func TestUserCrontab(t *testing.T) {
	withLocal(t, "Europe/Rome")
	ct := &fakeCrontab{content: "MAILTO=me@example.com\n0 3 * * * /home/me/backup.sh\n"}
	ct.install(t)

	o := Options{Times: []string{"05:00", "14:00"}, Binary: "/home/me/.local/bin/wpatrol", Output: "/home/me/.local/state/wpatrol/last-scan.txt"}
	if _, err := InstallUser(o); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"MAILTO=me@example.com\n0 3 * * * /home/me/backup.sh\n# BEGIN wpatrol",
		"0 5 * * * ", "nice -n 19 /home/me/.local/bin/wpatrol scan --notify --color never --output-file /home/me/.local/state/wpatrol/last-scan.txt\n",
		"0 14 * * * ", "# END wpatrol\n",
	} {
		if !strings.Contains(ct.content, want) {
			t.Errorf("crontab lacks %q:\n%s", want, ct.content)
		}
	}
	if lines := InstalledUser(); len(lines) != 4 || !strings.Contains(lines[2], "wpatrol vulnerabilities update --quiet") ||
		!strings.Contains(lines[3], "/home/me/.local/bin/wpatrol self-update --auto --color never") {
		t.Errorf("installed: %v", lines)
	}

	// Reinstalling replaces the block, keeping the other entries.
	o.Times = []string{"06:00"}
	if _, err := InstallUser(o); err != nil {
		t.Fatal(err)
	}
	if strings.Count(ct.content, "# BEGIN wpatrol") != 1 || strings.Contains(ct.content, "0 5 * * *") ||
		!strings.Contains(ct.content, "0 6 * * *") || !strings.Contains(ct.content, "backup.sh") {
		t.Errorf("after reinstall:\n%s", ct.content)
	}

	removed, err := RemoveUser()
	if err != nil || len(removed) != 1 {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if ct.content != "MAILTO=me@example.com\n0 3 * * * /home/me/backup.sh\n" {
		t.Errorf("after remove:\n%q", ct.content)
	}
	if removed, _ := RemoveUser(); removed != nil {
		t.Errorf("second remove: %v", removed)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/home/me/bin/wpatrol": "/home/me/bin/wpatrol",
		"/home/my site/x":      "'/home/my site/x'",
		"/it's":                `'/it'\''s'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestFeedMinute(t *testing.T) {
	seen := map[int]bool{}
	for _, id := range []string{"0f1e2d3c4b5a69788796a5b4c3d2e1f0", "a1b2c3d4e5f60718293a4b5c6d7e8f90", "5d41402abc4b2a76b9719d911017c592",
		"7d793037a0760186574b0282f2f435e7", "e4d909c290d0fb1ca068ffaddf22cbd0", "9e107d9d372bb6826bd81d3542a419d6"} {
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		os.WriteFile(filepath.Join(root, "etc", "machine-id"), []byte(id+"\n"), 0o644)
		m := FeedMinute(root)
		if m < 0 || m > 59 || FeedMinute(root) != m {
			t.Fatalf("minute %d for %s", m, id)
		}
		seen[m] = true
	}
	if len(seen) < 4 {
		t.Errorf("machines should spread over the hour: %v", seen)
	}
}

func TestParseInstalled(t *testing.T) {
	withLocal(t, "UTC")
	e := CronEntry(Options{Times: []string{"05:00", "14:30"}, Timezone: "Europe/Rome", Binary: "/b", FeedMinute: 41}, "")
	if times, zone, ok := parseInstalled(e); !ok || strings.Join(times, ",") != "05:00,14:30" || zone != "Europe/Rome" {
		t.Errorf("cron: %v %q %v\n%s", times, zone, ok, e)
	}
	if !strings.Contains(e, "41 * * * * root nice -n 19 /b vulnerabilities update --quiet") {
		t.Errorf("cron feed line:\n%s", e)
	}
	e = CronEntry(Options{Times: []string{"06:00"}, Binary: "/b"}, "")
	if times, zone, ok := parseInstalled(e); !ok || strings.Join(times, ",") != "06:00" || zone != "" {
		t.Errorf("cron without zone: %v %q %v", times, zone, ok)
	}
}

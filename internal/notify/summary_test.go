package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/version"
)

func summaryConfig(t *testing.T, period string) *config.Config {
	t.Helper()
	yes := true
	cfg := &config.Config{ServerName: "web-01", StateDir: t.TempDir()}
	cfg.Notify.MinSeverity = "medium"
	cfg.Notify.ReportUnchecked = &yes
	cfg.Notify.UpdateCheck = &yes
	cfg.Notify.Summary = period
	cfg.Notify.SummaryDay = "monday"
	return cfg
}

func day(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
	if err != nil {
		panic(err)
	}
	return t
}

func TestSummaryDue(t *testing.T) {
	weekly := summaryConfig(t, "weekly")
	daily := summaryConfig(t, "daily")
	off := summaryConfig(t, "off")
	// 2026-11-09 is a Monday.
	cases := []struct {
		cfg       *config.Config
		last, now string
		want      bool
	}{
		{weekly, "", "2026-11-11 05:00", true}, // never sent
		{weekly, "2026-11-09 05:00", "2026-11-09 14:00", false},
		{weekly, "2026-11-09 05:00", "2026-11-15 14:00", false},
		{weekly, "2026-11-09 05:00", "2026-11-16 05:00", true},
		{weekly, "2026-11-02 05:00", "2026-11-12 05:00", true}, // missed Monday: Thursday sends it
		{daily, "2026-11-09 05:00", "2026-11-09 14:00", false},
		{daily, "2026-11-09 14:00", "2026-11-10 05:00", true},
		{off, "", "2026-11-09 05:00", false},
	}
	for _, c := range cases {
		var last time.Time
		if c.last != "" {
			last = day(c.last)
		}
		if got := SummaryDue(c.cfg, last, day(c.now)); got != c.want {
			t.Errorf("%s last=%q now=%q: due = %v, want %v", c.cfg.Notify.Summary, c.last, c.now, got, c.want)
		}
	}
}

func TestReportSummaryAndUpdate(t *testing.T) {
	saved := version.Version
	version.Version = "v0.1.3"
	defer func() { version.Version = saved }()

	cfg := summaryConfig(t, "weekly")
	rep := checks.Report{
		Sites:    []discovery.Site{{Name: "blog", WebRoot: "/s"}, {Name: "shop", WebRoot: "/t"}},
		Findings: []findings.Finding{finding(findings.High, "/s", "/s/x.php")},
	}
	ctx := context.Background()
	rec := &recorder{}

	// Monday 05:00, first run: the new finding and the summary, which also
	// announces v0.1.5.
	res, err := Report(ctx, cfg, rep, []Notifier{rec}, RunInfo{Now: day("2026-11-09 05:00"), Latest: "v0.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.msgs) != 2 || rec.msgs[1].Summary == nil || !res.SummarySent || res.UpdateSent != "v0.1.5" {
		t.Fatalf("expected findings + summary, got %d messages, %+v", len(rec.msgs), res)
	}
	if h := rec.msgs[1].Headline(); !strings.Contains(h, "1 open problem(s): 1 high") || !strings.Contains(h, "update v0.1.5 available") {
		t.Errorf("summary headline = %q", h)
	}

	// Monday 14:00: nothing new, summary already sent, update already announced.
	rec.msgs = nil
	if res, err = Report(ctx, cfg, rep, []Notifier{rec}, RunInfo{Now: day("2026-11-09 14:00"), Latest: "v0.1.5"}); err != nil || len(rec.msgs) != 0 {
		t.Fatalf("expected nothing, got %d messages (%v)", len(rec.msgs), err)
	}

	// Wednesday: v0.1.6 is out → one update notice.
	if _, err = Report(ctx, cfg, rep, []Notifier{rec}, RunInfo{Now: day("2026-11-11 05:00"), Latest: "v0.1.6"}); err != nil {
		t.Fatal(err)
	}
	if len(rec.msgs) != 1 || rec.msgs[0].Update == nil || rec.msgs[0].Update.Latest != "v0.1.6" {
		t.Fatalf("expected one update notice, got %+v", rec.msgs)
	}

	// Following Monday, delivery fails: retried at the next run.
	rec.msgs = nil
	broken := &recorder{err: context.DeadlineExceeded}
	if _, err = Report(ctx, cfg, rep, []Notifier{broken}, RunInfo{Now: day("2026-11-16 05:00"), Latest: "v0.1.6"}); err == nil {
		t.Fatal("expected the delivery error")
	}
	if _, err = Report(ctx, cfg, rep, []Notifier{rec}, RunInfo{Now: day("2026-11-16 14:00"), Latest: "v0.1.6"}); err != nil {
		t.Fatal(err)
	}
	if len(rec.msgs) != 1 || rec.msgs[0].Summary == nil {
		t.Fatalf("expected the summary on retry, got %+v", rec.msgs)
	}
}

func TestNoUpdateNoticeWhenUpToDateOrUnknown(t *testing.T) {
	saved := version.Version
	version.Version = "v0.1.5"
	defer func() { version.Version = saved }()
	cfg := summaryConfig(t, "off")
	rec := &recorder{}
	for _, latest := range []string{"v0.1.5", "v0.1.4", ""} {
		if _, err := Report(context.Background(), cfg, checks.Report{}, []Notifier{rec}, RunInfo{Latest: latest}); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.msgs) != 0 {
		t.Errorf("expected no messages, got %+v", rec.msgs)
	}
}

func TestSummaryRendering(t *testing.T) {
	m := Message{Server: "web-01", Version: "v0.1.3", Names: map[string]string{"/s": "blog"},
		Summary: &Summary{Period: "weekly", Sites: 43, Skipped: 5, Scan: day("2026-11-09 05:00"), Unchecked: 1,
			Open: []findings.Finding{finding(findings.Critical, "/s", "/s/a.php"), finding(findings.High, "/s", "/s/b.php")}, Latest: "v0.1.5"}}

	ps := Discord{}.payloads(m)
	checkLimits(t, ps)
	if len(ps) != 1 || len(ps[0].Embeds) != 1 {
		t.Fatalf("expected one message with one embed: %+v", ps)
	}
	e := ps[0].Embeds[0]
	for _, want := range []string{"v0.1.3 → v0.1.5 available", "43 site(s) checked", "1 check(s) could not run", "2 open problem(s)", "blog: 2", "5 path(s) not scanned"} {
		if !strings.Contains(e.Description, want) {
			t.Errorf("Discord summary lacks %q:\n%s", want, e.Description)
		}
	}
	if e.Color != discordColors[findings.Critical] || e.Footer == nil {
		t.Errorf("unexpected color or footer: %+v", e)
	}

	body := emailBody(m)
	for _, want := range []string{"weekly summary", "v0.1.5 available", "43 site(s) checked", "🔴 CRITICAL", "stops arriving"} {
		if !strings.Contains(body, want) {
			t.Errorf("email summary lacks %q:\n%s", want, body)
		}
	}

	up := Message{Server: "web-01", Version: "v0.1.3", Update: &Update{Installed: "v0.1.3", Latest: "v0.1.5"}}
	if !strings.Contains(Discord{}.payloads(up)[0].Embeds[0].Description, "sudo wpatrol self-update") || !strings.Contains(emailBody(up), "self-update") {
		t.Error("update notice should tell how to update")
	}
	clean := Message{Server: "web-01", Version: "v0.1.5", Summary: &Summary{Period: "weekly", Sites: 3, Scan: day("2026-11-09 05:00"), Latest: "v0.1.5"}}
	if e := (Discord{}).payloads(clean)[0].Embeds[0]; e.Color != discordColorOK || !strings.Contains(e.Description, "up to date") || !strings.Contains(e.Description, "No open problems") {
		t.Errorf("clean summary: %+v", e)
	}
}

func TestLevelInMessages(t *testing.T) {
	m := Message{Server: "web-01", Version: "v0.9.0", Level: 3, Names: map[string]string{"/s": "blog"},
		Summary: &Summary{Period: "weekly", Sites: 2, Scan: day("2026-11-16 05:00"), BelowLevel: 7,
			Open: []findings.Finding{finding(findings.High, "/s", "/s/a.php")}}}
	e := Discord{}.payloads(m)[0].Embeds[0]
	if e.Footer == nil || e.Footer.Text != "wpatrol v0.9.0 · web-01 · level 3" || !strings.Contains(e.Description, "7 finding(s) below level 3") {
		t.Errorf("Discord: footer %+v, description:\n%s", e.Footer, e.Description)
	}
	body := emailBody(m)
	for _, want := range []string{"wpatrol v0.9.0, web-01, level 3", "7 finding(s) below level 3"} {
		if !strings.Contains(body, want) {
			t.Errorf("email lacks %q:\n%s", want, body)
		}
	}
	// New findings carry the level in the footer too.
	m.Summary, m.Changes = nil, Changes{New: []findings.Finding{finding(findings.High, "/s", "/s/a.php")}}
	if f := (Discord{}).payloads(m)[0].Embeds[0].Footer; f == nil || !strings.HasSuffix(f.Text, "level 3") {
		t.Errorf("findings footer: %+v", f)
	}
	if !strings.Contains(emailBody(m), "level 3") {
		t.Error("email of findings without the level")
	}
}

func TestUpdateNotices(t *testing.T) {
	cases := []struct {
		u    Update
		want []string
	}{
		{Update{Installed: "v0.12.2", Latest: "v0.12.3", Done: true}, []string{"updated from v0.12.2 to v0.12.3", "self-update --rollback"}},
		{Update{Installed: "v0.12.2", Latest: "v0.12.3", Failed: "v0.12.3 does not accept the configuration"}, []string{"automatic update to wpatrol v0.12.3 failed", "does not accept the configuration", "sudo wpatrol self-update"}},
		{Update{Installed: "v0.12.2", Latest: "v1.0.0", Manual: "patch"}, []string{"v1.0.0 available", "update.auto: patch", "release notes"}},
	}
	for _, c := range cases {
		m := Message{Server: "web-01", Version: "v0.12.2", Update: &c.u}
		texts := map[string]string{
			"email":    m.Headline() + "\n" + emailBody(m),
			"discord":  Discord{}.payloads(m)[0].Content + "\n" + Discord{}.payloads(m)[0].Embeds[0].Description,
			"slack":    Slack{}.payloads(m)[0].Text + "\n" + Slack{}.payloads(m)[0].Attachments[0].Blocks[0].Text.Text,
			"telegram": telegramTexts(m)[0],
		}
		for channel, text := range texts {
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("%s: %+v lacks %q:\n%s", channel, c.u, want, text)
				}
			}
		}
	}
}

// With automatic updates, a release the update job will install is not
// announced as available; one it will not install says why.
func TestUpdateNoticeWithAutoUpdate(t *testing.T) {
	saved := version.Version
	version.Version = "v0.12.2"
	defer func() { version.Version = saved }()
	cfg := summaryConfig(t, "off")
	cfg.Update.Auto = "patch"
	rec := &recorder{}
	if _, err := Report(context.Background(), cfg, checks.Report{}, []Notifier{rec}, RunInfo{Latest: "v0.12.3"}); err != nil || len(rec.msgs) != 0 {
		t.Fatalf("a patch release is left to the update job, got %+v (%v)", rec.msgs, err)
	}
	if _, err := Report(context.Background(), cfg, checks.Report{}, []Notifier{rec}, RunInfo{Latest: "v0.13.0"}); err != nil {
		t.Fatal(err)
	}
	if len(rec.msgs) != 1 || rec.msgs[0].Update == nil || rec.msgs[0].Update.Manual != "patch" {
		t.Errorf("expected a notice for a manual update, got %+v", rec.msgs)
	}
}

package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/update"
	"github.com/encodia/wpatrol/internal/version"
)

// Notifier is a notification channel.
type Notifier interface {
	Name() string
	Send(ctx context.Context, m Message) error
}

// FromConfig builds the configured channels.
func FromConfig(cfg *config.Config) []Notifier {
	var out []Notifier
	if d := cfg.Notify.Discord; d != nil {
		out = append(out, Discord{WebhookURL: d.WebhookURL, HTTP: &http.Client{Timeout: 30 * time.Second}})
	}
	if s := cfg.Notify.Slack; s != nil {
		out = append(out, Slack{WebhookURL: s.WebhookURL, HTTP: &http.Client{Timeout: 30 * time.Second}})
	}
	if t := cfg.Notify.Telegram; t != nil {
		out = append(out, Telegram{BotToken: t.BotToken, ChatID: t.ChatID, ThreadID: t.ThreadID, HTTP: &http.Client{Timeout: 30 * time.Second}})
	}
	if e := cfg.Notify.Email; e != nil {
		out = append(out, Email{
			Host: e.Host, Port: e.Port, Username: e.Username, Password: e.Password,
			From: e.From, To: e.To, Security: e.Security,
		})
	}
	if s := cfg.Notify.SES; s != nil {
		out = append(out, SES{
			Region: s.Region, From: s.From, To: s.To,
			AccessKeyID: s.AccessKeyID, SecretAccessKey: s.SecretAccessKey,
		})
	}
	return out
}

// Result tells what a notification run did.
type Result struct {
	Changes Changes
	// Sent lists the channels that received the messages.
	Sent []string
	// SummarySent and UpdateSent tell whether those messages went out.
	SummarySent bool
	UpdateSent  string
}

// RunInfo is what the caller knows about this run besides the scan.
type RunInfo struct {
	Now time.Time
	// Latest is the latest wpatrol release, "" when unknown (not checked,
	// check failed, or development build).
	Latest string
	// ForceSummary sends the summary regardless of the schedule.
	ForceSummary bool
	// ReportCommand shows the full results of this scan on the server
	// ("" when they were not saved).
	ReportCommand string
}

// StatePath is the state file inside the configured state directory.
func StatePath(cfg *config.Config) string {
	return filepath.Join(cfg.StateDir, "state.json")
}

// Report notifies what changed since the previous run, the periodic summary
// when it is due, and a newer release once. The state is saved only when
// every message reached every channel, so a failed delivery is retried at
// the next run instead of being lost.
func Report(ctx context.Context, cfg *config.Config, rep checks.Report, channels []Notifier, info RunInfo) (Result, error) {
	if len(channels) == 0 {
		return Result{}, errors.New("no notification channel configured (see `wpatrol config example`)")
	}
	if info.Now.IsZero() {
		info.Now = time.Now()
	}
	statePath := StatePath(cfg)
	st, err := LoadState(statePath)
	if err != nil {
		return Result{}, fmt.Errorf("reading %s: %w", statePath, err)
	}

	min := cfg.MinSeverity()
	var current []findings.Finding
	for _, f := range rep.Findings {
		if f.Severity >= min {
			current = append(current, f)
		}
	}
	var errs []findings.CheckError
	if *cfg.Notify.ReportUnchecked {
		errs = rep.Errors
	}
	res := Result{Changes: st.Diff(current, errs, rep.Errors, info.Now)}

	base := Message{Server: cfg.ServerName, Version: version.Version, Level: rep.Level, Names: names(rep), ReportCommand: info.ReportCommand}
	var msgs []Message
	if !res.Changes.Empty() {
		m := base
		m.Changes = res.Changes
		msgs = append(msgs, m)
	}

	// A release the update job will install is announced by the job when
	// it does: not as available.
	policy := cfg.UpdatePolicy()
	updateDue := (cfg.Notify.UpdateCheck == nil || *cfg.Notify.UpdateCheck) && info.Latest != "" &&
		newer(info.Latest, version.Version) && st.UpdateNotified != info.Latest && !policy.Allows(version.Version, info.Latest)
	summaryDue := info.ForceSummary || SummaryDue(cfg, st.LastSummary, info.Now)
	switch {
	case summaryDue:
		m := base
		m.Summary = &Summary{
			Period: cfg.Notify.Summary, Sites: len(rep.Sites), Skipped: len(rep.Skipped),
			Scan: info.Now, Unchecked: len(rep.Errors), BelowLevel: rep.BelowLevel, Excluded: len(rep.Excluded), Open: current, Latest: info.Latest,
		}
		if m.Summary.Period == "off" {
			m.Summary.Period = "on-demand"
		}
		findings.Sort(m.Summary.Open)
		msgs = append(msgs, m)
	case updateDue:
		m := base
		m.Update = &Update{Installed: version.Version, Latest: info.Latest}
		if policy != update.Off {
			m.Update.Manual = string(policy)
		}
		msgs = append(msgs, m)
	}

	if len(msgs) == 0 {
		return res, st.Save(statePath)
	}
	var failed []error
	for _, ch := range channels {
		ok := true
		for _, m := range msgs {
			if err := ch.Send(ctx, m); err != nil {
				failed = append(failed, err)
				ok = false
				break
			}
		}
		if ok {
			res.Sent = append(res.Sent, ch.Name())
		}
	}
	if len(failed) > 0 {
		return res, errors.Join(failed...)
	}
	if summaryDue {
		st.LastSummary = info.Now
		res.SummarySent = true
	}
	if updateDue {
		// A summary also announces the update: do not announce it again.
		st.UpdateNotified = info.Latest
		res.UpdateSent = info.Latest
	}
	return res, st.Save(statePath)
}

// SummaryDue reports whether the periodic summary should be sent: it goes
// out with the first scan after the start of the period (midnight for daily,
// midnight of the configured weekday for weekly). The first run ever sends
// one, which also confirms that notifications work.
func SummaryDue(cfg *config.Config, last, now time.Time) bool {
	var start time.Time
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	switch cfg.Notify.Summary {
	case "daily":
		start = midnight
	case "weekly":
		back := (int(now.Weekday()) - int(cfg.SummaryWeekday()) + 7) % 7
		start = midnight.AddDate(0, 0, -back)
	default:
		return false
	}
	return last.Before(start)
}

// SendUpdate notifies what the update job did (u.Done or u.Failed) to every
// channel; it returns the errors of the channels that failed.
func SendUpdate(ctx context.Context, cfg *config.Config, channels []Notifier, u Update) error {
	msg := Message{Server: cfg.ServerName, Version: version.Version, Update: &u}
	var errs []error
	for _, ch := range channels {
		if err := ch.Send(ctx, msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Test sends a test message to every channel and returns one error per
// failed channel.
func Test(ctx context.Context, cfg *config.Config, channels []Notifier) map[string]error {
	msg := Message{Server: cfg.ServerName, Version: version.Version, Test: true}
	out := map[string]error{}
	for _, ch := range channels {
		out[ch.Name()] = ch.Send(ctx, msg)
	}
	return out
}

func names(rep checks.Report) map[string]string {
	m := make(map[string]string, len(rep.Sites))
	for _, s := range rep.Sites {
		m[s.WebRoot] = s.Name
	}
	return m
}

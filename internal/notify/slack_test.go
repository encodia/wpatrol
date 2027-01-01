package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/encodia/wpatrol/internal/findings"
)

// fakeSlack records the payloads it receives and rejects those over the
// limits; it answers 429 to the first request when rateLimit is set.
type fakeSlack struct {
	mu        sync.Mutex
	payloads  []slackPayload
	rateLimit bool
}

func (f *fakeSlack) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.rateLimit {
			f.rateLimit = false
			w.Header().Set("Retry-After", "0.01")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		var p slackPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "invalid_payload", http.StatusBadRequest)
			return
		}
		for _, a := range p.Attachments {
			for _, b := range a.Blocks {
				if b.Text != nil && utf8.RuneCountInString(b.Text.Text) > slackMaxSectionText {
					http.Error(w, "invalid_blocks", http.StatusBadRequest)
					return
				}
			}
		}
		f.payloads = append(f.payloads, p)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSlackPayload(t *testing.T) {
	fake := &fakeSlack{rateLimit: true}
	srv := fake.server(t)
	s := Slack{WebhookURL: srv.URL, HTTP: srv.Client()}
	if err := s.Send(context.Background(), testMessage(2)); err != nil {
		t.Fatal(err)
	}
	if len(fake.payloads) != 1 {
		t.Fatalf("expected 1 payload after the 429 retry, got %d", len(fake.payloads))
	}
	p := fake.payloads[0]
	if !strings.HasPrefix(p.Text, "🚨 *wpatrol* · ") || !strings.Contains(p.Text, "2 critical, 2 medium") {
		t.Errorf("unexpected text: %q", p.Text)
	}
	// 2 sites + resolved.
	if len(p.Attachments) != 3 || p.Attachments[0].Color != slackColors[findings.Critical] || p.Attachments[2].Color != slackColorOK {
		t.Fatalf("unexpected attachments: %+v", p.Attachments)
	}
	site := p.Attachments[0].Blocks[0].Text.Text
	for _, want := range []string{"*📁 site00*", "🔴 *CRITICAL*", "`/home/u/webapps/site00/wp-includes/load.php`"} {
		if !strings.Contains(site, want) {
			t.Errorf("site text lacks %q:\n%s", want, site)
		}
	}
	last := p.Attachments[2].Blocks
	if len(last) != 2 || last[1].Type != "context" || last[1].Elements[0].Text != "wpatrol test · web-01" {
		t.Errorf("the last attachment should carry the signature: %+v", last)
	}
}

func TestSlackEscapesSiteText(t *testing.T) {
	m := Message{Server: "web-01", Version: "test", Names: map[string]string{"/s": "<!channel>"}}
	m.New = []findings.Finding{{Severity: findings.High, Check: "database", Site: "/s", Path: "/s/a`b<c>.php",
		Message: "injected <script> & <!here> <https://evil.example|click>"}}
	p := Slack{}.payloads(m)[0]
	text := p.Attachments[0].Blocks[0].Text.Text
	for _, bad := range []string{"<!channel>", "<!here>", "<script>", "<https://", "a`b"} {
		if strings.Contains(text, bad) {
			t.Errorf("site text contains %q:\n%s", bad, text)
		}
	}
	if !strings.Contains(text, "&lt;script&gt; &amp; &lt;!here&gt;") || !strings.Contains(text, "`/s/a'b&lt;c&gt;.php`") {
		t.Errorf("unexpected escaping:\n%s", text)
	}
}

func TestSlackLimits(t *testing.T) {
	s := Slack{}
	for _, c := range []struct{ sites, perSite int }{{1, 1}, {3, 25}, {12, 20}, {43, 8}, {200, 3}} {
		ps := s.payloads(bigMessage(c.sites, c.perSite))
		if len(ps) > slackMaxMessages {
			t.Errorf("%d sites: %d messages, max %d", c.sites, len(ps), slackMaxMessages)
		}
		for i, p := range ps {
			if len(p.Attachments) > slackMaxAttachments {
				t.Errorf("%d sites, message %d: %d attachments", c.sites, i, len(p.Attachments))
			}
			for _, a := range p.Attachments {
				if n := utf8.RuneCountInString(a.Blocks[0].Text.Text); n > slackMaxSectionText {
					t.Errorf("%d sites, message %d: section of %d characters", c.sites, i, n)
				}
			}
		}
		last := ps[len(ps)-1].Attachments
		if c.sites > 40 && !strings.Contains(last[len(last)-1].Blocks[0].Text.Text, "more site") {
			t.Errorf("%d sites: expected a 'more sites' attachment at the end", c.sites)
		}
		if b := last[len(last)-1].Blocks; b[len(b)-1].Type != "context" {
			t.Errorf("%d sites: the last attachment should carry the signature", c.sites)
		}
	}
	ps := s.payloads(bigMessage(1, 300))
	if !strings.Contains(ps[0].Attachments[0].Blocks[0].Text.Text, "more on this site") {
		t.Error("expected the per-site summary line")
	}
}

func TestSlackSendSplitsMessages(t *testing.T) {
	fake := &fakeSlack{}
	srv := fake.server(t)
	s := Slack{WebhookURL: srv.URL, HTTP: srv.Client()}
	if err := s.Send(context.Background(), bigMessage(14, 10)); err != nil {
		t.Fatal(err)
	}
	if len(fake.payloads) < 2 || !strings.Contains(fake.payloads[1].Text, "(continued)") {
		t.Errorf("expected the report to be split, got %d message(s)", len(fake.payloads))
	}
}

func TestSlackErrors(t *testing.T) {
	s := Slack{WebhookURL: "https://127.0.0.1:1/services/T0/B0/SECRET", HTTP: &http.Client{Timeout: time.Second}}
	if err := s.Send(context.Background(), testMessage(1)); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error must not contain the webhook token: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no_service", http.StatusNotFound)
	}))
	defer srv.Close()
	s = Slack{WebhookURL: srv.URL, HTTP: srv.Client()}
	if err := s.Send(context.Background(), testMessage(1)); err == nil || !strings.Contains(err.Error(), "slack: HTTP 404: no_service") {
		t.Errorf("expected Slack's error code: %v", err)
	}
}

func TestSlackSummaryAndNotices(t *testing.T) {
	m := Message{Server: "web-01", Version: "v0.1.3", Level: 3, Names: map[string]string{"/s": "blog"},
		Summary: &Summary{Period: "weekly", Sites: 43, Skipped: 5, Scan: day("2026-11-09 05:00"), Unchecked: 1,
			Open: []findings.Finding{finding(findings.Critical, "/s", "/s/a.php"), finding(findings.High, "/s", "/s/b.php")}, Latest: "v0.1.5"}}
	ps := Slack{}.payloads(m)
	if len(ps) != 1 || len(ps[0].Attachments) != 1 {
		t.Fatalf("expected one message with one attachment: %+v", ps)
	}
	a := ps[0].Attachments[0]
	text := a.Blocks[0].Text.Text
	for _, want := range []string{"*🔴 web-01*", "v0.1.3 → v0.1.5 available", "43 site(s) checked", "*2 open problem(s)*", "blog: 2", "5 path(s) not scanned"} {
		if !strings.Contains(text, want) {
			t.Errorf("Slack summary lacks %q:\n%s", want, text)
		}
	}
	if a.Color != slackColors[findings.Critical] || a.Blocks[1].Elements[0].Text != "wpatrol v0.1.3 · web-01 · level 3" {
		t.Errorf("unexpected color or signature: %+v", a)
	}

	up := Message{Server: "web-01", Version: "v0.1.3", Update: &Update{Installed: "v0.1.3", Latest: "v0.1.5"}}
	if !strings.Contains(Slack{}.payloads(up)[0].Attachments[0].Blocks[0].Text.Text, "sudo wpatrol self-update") {
		t.Error("update notice should tell how to update")
	}
	test := Slack{}.payloads(Message{Server: "web-01", Version: "v0.1.3", Test: true})[0]
	if !strings.HasPrefix(test.Text, "✅") || test.Attachments[0].Color != slackColorOK {
		t.Errorf("test message: %+v", test)
	}
}

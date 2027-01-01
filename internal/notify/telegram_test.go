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

	"github.com/encodia/wpatrol/internal/findings"
)

// Not a real token, and not shaped like one (no "AA" after the colon), so
// that secret scanners do not report it.
const testBotToken = "123456789:fake-token-for-wpatrol-tests-only"

// fakeTelegram is a Bot API that records the messages it receives and
// rejects those over the length limit; it answers 429 to the first request
// when rateLimit is set, with the wait in the body as Telegram does.
type fakeTelegram struct {
	mu        sync.Mutex
	msgs      []telegramMessage
	paths     []string
	rateLimit bool
}

func (f *fakeTelegram) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if f.rateLimit {
			f.rateLimit = false
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`))
			return
		}
		var m telegramMessage
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil || utf16Len(m.Text) > telegramMaxText {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: message is too long"}`))
			return
		}
		f.paths = append(f.paths, r.URL.Path)
		f.msgs = append(f.msgs, m)
		w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// balanced tells whether the HTML tags Telegram accepts are closed.
func balanced(s string) bool {
	for _, tag := range []string{"b", "i", "code"} {
		if strings.Count(s, "<"+tag+">") != strings.Count(s, "</"+tag+">") {
			return false
		}
	}
	return true
}

func TestTelegramSend(t *testing.T) {
	fake := &fakeTelegram{rateLimit: true}
	srv := fake.server(t)
	tg := Telegram{BotToken: testBotToken, ChatID: "-1001234567890", ThreadID: 7, HTTP: srv.Client(), API: srv.URL}
	start := time.Now()
	if err := tg.Send(context.Background(), testMessage(2)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < time.Second {
		t.Error("the retry_after of the 429 was not respected")
	}
	if len(fake.msgs) != 1 || fake.paths[0] != "/bot"+testBotToken+"/sendMessage" {
		t.Fatalf("unexpected requests: %v", fake.paths)
	}
	m := fake.msgs[0]
	if m.ChatID != "-1001234567890" || m.ThreadID != 7 || m.ParseMode != "HTML" || m.LinkPreview == nil || !m.LinkPreview.IsDisabled {
		t.Errorf("unexpected message: %+v", m)
	}
	for _, want := range []string{"🚨 <b>wpatrol</b> · web-01: 4 new finding(s): 2 critical, 2 medium; 1 resolved", "<b>📁 site00</b>", "🔴 <b>CRITICAL</b>",
		"<code>/home/u/webapps/site00/wp-includes/load.php</code>", "<b>✅ 1 problem(s) resolved</b>", "<i>wpatrol test · web-01</i>"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("message lacks %q:\n%s", want, m.Text)
		}
	}
	if !balanced(m.Text) {
		t.Errorf("unbalanced HTML:\n%s", m.Text)
	}
}

func TestTelegramEscapesSiteText(t *testing.T) {
	m := Message{Server: "web<01>", Version: "test", Names: map[string]string{"/s": "<b>shop</b>"}}
	m.New = []findings.Finding{{Severity: findings.High, Check: "database", Site: "/s", Path: "/s/<a>&.php",
		Message: `injected <script src="x"> & <a href="https://evil.example">click</a>`}}
	text := telegramTexts(m)[0]
	for _, bad := range []string{"<script", "<a href", "<b>shop</b>", "web<01>"} {
		if strings.Contains(text, bad) {
			t.Errorf("message contains %q:\n%s", bad, text)
		}
	}
	if !strings.Contains(text, "&lt;script src=&#34;x&#34;&gt; &amp;") || !strings.Contains(text, "<code>/s/&lt;a&gt;&amp;.php</code>") || !balanced(text) {
		t.Errorf("unexpected escaping:\n%s", text)
	}
}

func TestTelegramLimits(t *testing.T) {
	for _, c := range []struct{ sites, perSite int }{{1, 1}, {3, 25}, {12, 20}, {43, 8}, {200, 3}} {
		texts := telegramTexts(bigMessage(c.sites, c.perSite))
		if len(texts) > telegramMaxMessages {
			t.Errorf("%d sites: %d messages, max %d", c.sites, len(texts), telegramMaxMessages)
		}
		for i, text := range texts {
			if n := utf16Len(text); n > telegramMaxText {
				t.Errorf("%d sites, message %d: %d characters", c.sites, i, n)
			}
			if !balanced(text) || !strings.HasSuffix(text, "<i>wpatrol test · web-01</i>") {
				t.Errorf("%d sites, message %d: unbalanced HTML or no signature", c.sites, i)
			}
			if i > 0 && !strings.Contains(text, "(continued)") {
				t.Errorf("%d sites, message %d: no continuation header", c.sites, i)
			}
		}
		if last := texts[len(texts)-1]; c.sites > 40 && !strings.Contains(last, "more site(s)") {
			t.Errorf("%d sites: expected a 'more sites' note at the end", c.sites)
		}
	}
	if !strings.Contains(telegramTexts(bigMessage(1, 300))[0], "more on this site") {
		t.Error("expected the per-site summary line")
	}
}

func TestTelegramErrors(t *testing.T) {
	tg := Telegram{BotToken: testBotToken, ChatID: "1", HTTP: &http.Client{Timeout: time.Second}, API: "https://127.0.0.1:1"}
	if err := tg.Send(context.Background(), testMessage(1)); err == nil || strings.Contains(err.Error(), "fake-token") {
		t.Errorf("error must not contain the bot token: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
	}))
	defer srv.Close()
	tg = Telegram{BotToken: testBotToken, ChatID: "1", HTTP: srv.Client(), API: srv.URL}
	if err := tg.Send(context.Background(), testMessage(1)); err == nil || err.Error() != "telegram: HTTP 400: Bad Request: chat not found" {
		t.Errorf("expected Telegram's description: %v", err)
	}
}

func TestTelegramSummaryAndNotices(t *testing.T) {
	m := Message{Server: "web-01", Version: "v0.1.3", Level: 3, Names: map[string]string{"/s": "blog"},
		Summary: &Summary{Period: "weekly", Sites: 43, Skipped: 5, Scan: day("2026-11-09 05:00"), Unchecked: 1,
			Open: []findings.Finding{finding(findings.Critical, "/s", "/s/a.php"), finding(findings.High, "/s", "/s/b.php")}, Latest: "v0.1.5"}}
	texts := telegramTexts(m)
	if len(texts) != 1 {
		t.Fatalf("expected one message: %v", texts)
	}
	for _, want := range []string{"📊 <b>wpatrol</b>", "<b>🔴 web-01</b>", "v0.1.3 → v0.1.5 available", "43 site(s) checked", "<b>2 open problem(s)</b>", "blog: 2", "<i>wpatrol v0.1.3 · web-01 · level 3</i>"} {
		if !strings.Contains(texts[0], want) {
			t.Errorf("summary lacks %q:\n%s", want, texts[0])
		}
	}
	up := Message{Server: "web-01", Version: "v0.1.3", Update: &Update{Installed: "v0.1.3", Latest: "v0.1.5"}}
	if !strings.Contains(telegramTexts(up)[0], "<code>sudo wpatrol self-update</code>") {
		t.Error("update notice should tell how to update")
	}
	if test := telegramTexts(Message{Server: "web-01", Version: "v0.1.3", Test: true})[0]; !strings.HasPrefix(test, "✅") || !balanced(test) {
		t.Errorf("test message: %s", test)
	}
}

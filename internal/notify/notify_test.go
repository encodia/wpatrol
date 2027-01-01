package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func finding(sev findings.Severity, site, path string) findings.Finding {
	return findings.Finding{Severity: sev, Check: "core-integrity", Site: site, Path: path, Message: "core file differs"}
}

func TestStateDiff(t *testing.T) {
	st := &State{Notified: map[string]Entry{}}
	a := finding(findings.Critical, "/s1", "/s1/a.php")
	b := finding(findings.High, "/s1", "/s1/b.php")
	now := time.Now()

	ch := st.Diff([]findings.Finding{a, b}, nil, nil, now)
	if len(ch.New) != 2 || ch.Resolved != 0 {
		t.Fatalf("first run: %+v", ch)
	}
	if ch = st.Diff([]findings.Finding{a, b}, nil, nil, now); !ch.Empty() {
		t.Fatalf("second run should be empty: %+v", ch)
	}
	if ch = st.Diff([]findings.Finding{a}, nil, nil, now); len(ch.New) != 0 || ch.Resolved != 1 {
		t.Fatalf("b fixed: %+v", ch)
	}
	// The check fails on s1: a disappears from the results but is not resolved.
	failed := []findings.CheckError{{Check: "core-integrity", Site: "/s1", Message: "network error"}}
	if ch = st.Diff(nil, nil, failed, now); ch.Resolved != 0 {
		t.Fatalf("a must not be resolved when its check failed: %+v", ch)
	}
	// A check that could not run anywhere (no site) protects every site.
	everywhere := []findings.CheckError{{Check: "core-integrity", Message: "feed unavailable"}}
	if ch = st.Diff(nil, nil, everywhere, now); ch.Resolved != 0 {
		t.Fatalf("a must not be resolved when its check ran nowhere: %+v", ch)
	}
	if ch = st.Diff(nil, nil, nil, now); ch.Resolved != 1 {
		t.Fatalf("a fixed: %+v", ch)
	}
}

func TestStateSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	st, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Diff([]findings.Finding{finding(findings.High, "/s", "/s/x.php")}, nil, nil, time.Now())
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	again, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Notified) != 1 {
		t.Errorf("state not persisted: %+v", again)
	}
}

// fakeDiscord records the payloads it receives; it answers 429 to the
// first request when rateLimit is set.
type fakeDiscord struct {
	mu        sync.Mutex
	payloads  []discordPayload
	rateLimit bool
	fail      bool
}

func (f *fakeDiscord) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.rateLimit {
			f.rateLimit = false
			w.Header().Set("Retry-After", "0.01")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if f.fail {
			http.Error(w, `{"message": "Unknown Webhook"}`, http.StatusNotFound)
			return
		}
		var p discordPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("invalid payload: %v", err)
		}
		f.payloads = append(f.payloads, p)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testMessage(n int) Message {
	m := Message{Server: "web-01", Version: "test", Names: map[string]string{}}
	for i := 0; i < n; i++ {
		site := fmt.Sprintf("/home/u/webapps/site%02d", i)
		m.Names[site] = fmt.Sprintf("site%02d", i)
		m.New = append(m.New,
			finding(findings.Critical, site, site+"/wp-includes/load.php"),
			finding(findings.Medium, site, site+"/wp-admin/about.php"))
	}
	m.Resolved = 1
	return m
}

func TestDiscordPayload(t *testing.T) {
	fake := &fakeDiscord{rateLimit: true}
	srv := fake.server(t)
	d := Discord{WebhookURL: srv.URL, HTTP: srv.Client()}

	if err := d.Send(context.Background(), testMessage(2)); err != nil {
		t.Fatal(err)
	}
	if len(fake.payloads) != 1 {
		t.Fatalf("expected 1 payload after the 429 retry, got %d", len(fake.payloads))
	}
	p := fake.payloads[0]
	if !strings.Contains(p.Content, "2 critical, 2 medium") || p.AllowedMentions == nil {
		t.Errorf("unexpected content: %q", p.Content)
	}
	// 2 sites + resolved.
	if len(p.Embeds) != 3 || p.Embeds[0].Color != discordColors[findings.Critical] {
		t.Errorf("unexpected embeds: %+v", p.Embeds)
	}
}

// bigMessage resembles the report that failed on a real server: many sites
// with long paths and several findings each.
func bigMessage(sites, perSite int) Message {
	m := Message{Server: "web-01", Version: "test", Names: map[string]string{}}
	for i := 0; i < sites; i++ {
		site := fmt.Sprintf("/home/user%02d/webapps/a-rather-long-site-name-%02d-it", i, i)
		m.Names[site] = fmt.Sprintf("a-rather-long-site-name-%02d-it", i)
		for j := 0; j < perSite; j++ {
			m.New = append(m.New, findings.Finding{
				Severity: findings.High, Check: "uploads-php", Site: site,
				Path:    fmt.Sprintf("%s/wp-content/uploads/redux/extension_compatibility/ReduxFramework_extension_%02d_extended.php", site, j),
				Message: "PHP file in the uploads directory",
			})
		}
	}
	m.Resolved = 3
	return m
}

func checkLimits(t *testing.T, ps []discordPayload) {
	t.Helper()
	if len(ps) > discordMaxMessages {
		t.Errorf("%d messages, max %d", len(ps), discordMaxMessages)
	}
	for i, p := range ps {
		if len(p.Embeds) > discordMaxEmbeds {
			t.Errorf("message %d: %d embeds", i, len(p.Embeds))
		}
		total := 0
		for _, e := range p.Embeds {
			if utf16Len(e.Description) > discordMaxDescription || utf16Len(e.Title) > discordMaxTitle {
				t.Errorf("message %d: embed over the limits", i)
			}
			total += embedSize(e)
		}
		if total > discordMaxTotal {
			t.Errorf("message %d: %d characters (UTF-16), max %d", i, total, discordMaxTotal)
		}
	}
}

func TestDiscordLimits(t *testing.T) {
	d := Discord{}
	for _, c := range []struct{ sites, perSite int }{{1, 1}, {3, 25}, {12, 20}, {43, 8}, {200, 3}} {
		ps := d.payloads(bigMessage(c.sites, c.perSite))
		checkLimits(t, ps)
		last := ps[len(ps)-1]
		if c.sites > 40 && !strings.Contains(last.Embeds[len(last.Embeds)-1].Title, "more site") {
			t.Errorf("%d sites: expected a 'more sites' embed at the end", c.sites)
		}
		if last.Embeds[len(last.Embeds)-1].Footer == nil {
			t.Errorf("%d sites: the last embed should carry the footer", c.sites)
		}
	}
	// A huge site is summarised, not cut in the middle of a line.
	ps := d.payloads(bigMessage(1, 300))
	checkLimits(t, ps)
	if !strings.Contains(ps[0].Embeds[0].Description, "more on this site") {
		t.Error("expected the per-site summary line")
	}
}

// strictDiscord rejects payloads over the limits, like the real API.
func TestDiscordSendSplitsMessages(t *testing.T) {
	var received []discordPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p discordPayload
		json.NewDecoder(r.Body).Decode(&p)
		total := 0
		for _, e := range p.Embeds {
			total += embedSize(e)
		}
		if total > discordMaxTotal || len(p.Embeds) > discordMaxEmbeds {
			http.Error(w, `{"embeds": ["Embed size exceeds maximum size of 6000"]}`, http.StatusBadRequest)
			return
		}
		received = append(received, p)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	d := Discord{WebhookURL: srv.URL, HTTP: srv.Client()}
	if err := d.Send(context.Background(), bigMessage(14, 10)); err != nil {
		t.Fatal(err)
	}
	if len(received) < 2 {
		t.Errorf("expected the report to be split, got %d message(s)", len(received))
	}
}

func TestDiscordErrorHidesWebhook(t *testing.T) {
	d := Discord{WebhookURL: "https://127.0.0.1:1/api/webhooks/1/SECRET", HTTP: &http.Client{Timeout: time.Second}}
	err := d.Send(context.Background(), testMessage(1))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error must not contain the webhook token: %v", err)
	}
}

// fakeSMTP is a minimal plain-text SMTP server that captures one message.
func fakeSMTP(t *testing.T) (host string, port int, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { fmt.Fprintf(conn, "%s\r\n", s) }
		say("220 fake ESMTP")
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				say("250-fake")
				say("250 8BITMIME")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				say("250 OK")
			case cmd == "DATA":
				say("354 go ahead")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				say("250 queued")
			case cmd == "QUIT":
				say("221 bye")
				got <- data.String()
				return
			default:
				say("250 OK")
			}
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, got
}

func TestEmailSend(t *testing.T) {
	host, port, got := fakeSMTP(t)
	e := Email{Host: host, Port: port, From: "wpatrol@example.com", To: []string{"erik@example.com"}, Security: "none"}
	if err := e.Send(context.Background(), testMessage(1)); err != nil {
		t.Fatal(err)
	}
	raw := <-got
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	if !strings.Contains(head, "Subject: [wpatrol] web-01: 2 new finding(s)") || !strings.Contains(head, "To: erik@example.com") {
		t.Errorf("unexpected headers:\n%s", head)
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	text := string(decoded)
	for _, want := range []string{"🔴 CRITICAL", "/home/u/webapps/site00/wp-includes/load.php", "1 previously reported"} {
		if !strings.Contains(text, want) {
			t.Errorf("body lacks %q:\n%s", want, text)
		}
	}
}

func TestEmailRequiresStartTLS(t *testing.T) {
	host, port, _ := fakeSMTP(t)
	e := Email{Host: host, Port: port, From: "a@b.c", To: []string{"d@e.f"}, Security: "starttls"}
	if err := e.Send(context.Background(), testMessage(1)); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("expected a STARTTLS error, got %v", err)
	}
}

// recorder is a Notifier that records messages or fails.
type recorder struct {
	msgs []Message
	err  error
}

func (r *recorder) Name() string { return "recorder" }
func (r *recorder) Send(_ context.Context, m Message) error {
	if r.err != nil {
		return r.err
	}
	r.msgs = append(r.msgs, m)
	return nil
}

func TestReportNotifiesOnceAndRetriesAfterFailure(t *testing.T) {
	yes := true
	cfg := &config.Config{ServerName: "web-01", StateDir: t.TempDir()}
	cfg.Notify.MinSeverity = "medium"
	cfg.Notify.ReportUnchecked = &yes

	rep := checks.Report{
		Sites: []discovery.Site{{Name: "blog", WebRoot: "/s"}},
		Findings: []findings.Finding{
			finding(findings.Critical, "/s", "/s/a.php"),
			finding(findings.Low, "/s", "/s/readme.txt"), // below min_severity
		},
	}
	ctx := context.Background()

	// Delivery fails: nothing is saved, so the problem is retried.
	broken := &recorder{err: errors.New("smtp down")}
	if _, err := Report(ctx, cfg, rep, []Notifier{broken}, RunInfo{}); err == nil {
		t.Fatal("expected the delivery error")
	}

	ok := &recorder{}
	res, err := Report(ctx, cfg, rep, []Notifier{ok}, RunInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ok.msgs) != 1 || len(res.Changes.New) != 1 || ok.msgs[0].Names["/s"] != "blog" {
		t.Fatalf("expected one message with the critical finding: %+v", res)
	}

	// Same problems again: nothing to send.
	if res, err = Report(ctx, cfg, rep, []Notifier{ok}, RunInfo{}); err != nil || !res.Changes.Empty() || len(ok.msgs) != 1 {
		t.Fatalf("expected nothing new: %+v %v", res, err)
	}
}

func TestSESSend(t *testing.T) {
	var got struct {
		FromEmailAddress string
		Destination      struct{ ToAddresses []string }
		Content          struct {
			Simple struct {
				Subject struct{ Data string }
				Body    struct{ Text struct{ Data string } }
			}
		}
	}
	var path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("invalid request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"MessageId":"test-id"}`))
	}))
	defer srv.Close()

	s := SES{Region: "eu-south-1", From: "wpatrol@example.com", To: []string{"erik@example.com"},
		AccessKeyID: "AKIATEST", SecretAccessKey: "secret", Endpoint: srv.URL}
	if err := s.Send(context.Background(), testMessage(1)); err != nil {
		t.Fatal(err)
	}
	if path != "/v2/email/outbound-emails" || !strings.Contains(auth, "AKIATEST/") || !strings.Contains(auth, "/eu-south-1/ses/") {
		t.Errorf("unexpected request: %s, auth %q", path, auth)
	}
	if got.FromEmailAddress != "wpatrol@example.com" || len(got.Destination.ToAddresses) != 1 {
		t.Errorf("unexpected addresses: %+v", got)
	}
	if !strings.HasPrefix(got.Content.Simple.Subject.Data, "[wpatrol] web-01:") ||
		!strings.Contains(got.Content.Simple.Body.Text.Data, "🔴 CRITICAL") {
		t.Errorf("unexpected content: %+v", got.Content)
	}
}

func TestSESErrorHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-ErrorType", "MessageRejected")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"message":"Email address is not verified."}`))
	}))
	defer srv.Close()
	s := SES{Region: "eu-south-1", From: "a@b.c", To: []string{"d@e.f"},
		AccessKeyID: "AKIATEST", SecretAccessKey: "secret", Endpoint: srv.URL}
	err := s.Send(context.Background(), testMessage(1))
	if err == nil || !strings.Contains(err.Error(), "sandbox") {
		t.Errorf("expected a hint about verified identities, got %v", err)
	}
}

func TestErrorForEverySite(t *testing.T) {
	m := Message{Server: "web-01", Version: "test", Names: map[string]string{"/s1": "blog"}, Changes: Changes{
		New:       []findings.Finding{finding(findings.High, "/s1", "/s1/x.php")},
		NewErrors: []findings.CheckError{{Check: "vulnerabilities", Message: "feed unavailable"}}}}
	groups := m.bySite()
	if len(groups) != 2 {
		t.Fatalf("groups: %+v", groups)
	}
	embed := siteEmbed(groups[1], m.fullReport())
	if groups[1].Name != "Every site" || strings.Contains(embed.Description, "``") || !strings.Contains(embed.Description, "[vulnerabilities] feed unavailable") {
		t.Errorf("discord: %q / %q", embed.Title, embed.Description)
	}
	if body := emailBody(m); !strings.Contains(body, "== Every site\n") || strings.Contains(body, "Every site ()") {
		t.Errorf("email:\n%s", body)
	}
}

// A deployment moves a site from releases/<n> to releases/<n+1>: its open
// problems are neither new again nor resolved.
func TestStateDiffAcrossDeployments(t *testing.T) {
	st := &State{Notified: map[string]Entry{}}
	at := func(release string) findings.Finding {
		site := "/srv/app/releases/" + release + "/public"
		return findings.Finding{Check: "sensitive-files", Severity: findings.Critical, Site: site, Path: site + "/.env", Message: "m"}
	}
	now := time.Now()
	if ch := st.Diff([]findings.Finding{at("160")}, nil, nil, now); len(ch.New) != 1 {
		t.Fatalf("first scan: %+v", ch)
	}
	if ch := st.Diff([]findings.Finding{at("161")}, nil, nil, now); !ch.Empty() {
		t.Errorf("after a deployment nothing changed, got %+v", ch)
	}
	if ch := st.Diff(nil, nil, nil, now); ch.Resolved != 1 {
		t.Errorf("fixed problem: %+v", ch)
	}
}

// Messages without room for every problem point to the saved report, or to
// a new scan when there is none.
func TestTruncatedMessagesPointToTheReport(t *testing.T) {
	var many []findings.Finding
	for i := 0; i < 200; i++ {
		many = append(many, findings.Finding{Check: "uploads-php", Severity: findings.High, Site: "/s1",
			Path: fmt.Sprintf("/s1/wp-content/uploads/2026/12/file-%03d.php", i), Message: "PHP file in uploads"})
	}
	m := Message{Server: "web-01", Version: "test", Names: map[string]string{"/s1": "blog"}, Changes: Changes{New: many}}
	for cmd, want := range map[string]string{"": "wpatrol scan", "sudo wpatrol report": "sudo wpatrol report"} {
		m.ReportCommand = cmd
		text := siteText(m.bySite()[0], discordMarkup, m.fullReport())
		if !strings.Contains(text, "more on this site: run `"+want+"` on the server") {
			t.Errorf("site text with %q:\n%s", cmd, text[len(text)-200:])
		}
		if body := emailBody(m); !strings.Contains(body, "Run `"+want+"` on the server for the full report.") {
			t.Errorf("email with %q does not point to %s", cmd, want)
		}
	}
	tg := telegramTexts(Message{Server: "web-01", Version: "test", ReportCommand: "sudo wpatrol report", Changes: Changes{New: many}})
	if !strings.Contains(strings.Join(tg, "\n"), "<code>sudo wpatrol report</code>") {
		t.Errorf("telegram does not point to the report:\n%s", strings.Join(tg, "\n"))
	}
}

// Counts and sizes in a message change, the problem is the same; one that
// gets worse is notified again.
func TestStateDiffFollowsTheProblem(t *testing.T) {
	st := &State{Notified: map[string]Entry{}}
	now := time.Now()
	f := finding(findings.High, "/s1", "/s1/wp-content/plugins/shop")
	f.Key, f.Message = "plugin shop", "20 known vulnerabilities"
	diff := func(what string, notified int) {
		t.Helper()
		if ch := st.Diff([]findings.Finding{f}, nil, nil, now); len(ch.New) != notified || ch.Resolved != 0 {
			t.Errorf("%s: %+v", what, ch)
		}
	}
	diff("new", 1)
	f.Message = "21 known vulnerabilities"
	diff("one more vulnerability", 0)
	f.Severity = findings.Critical
	diff("worse", 1)
	diff("as bad as before", 0)
	f.Severity = findings.High
	diff("better", 0)
	f.Severity = findings.Critical
	diff("as bad as it has already been", 0)
	if len(st.Notified) != 1 {
		t.Errorf("state: %+v", st.Notified)
	}
}

// The state of an earlier version, which identified problems by message.
func TestStateDiffFromEarlierVersion(t *testing.T) {
	first := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	a, b := finding(findings.High, "/s1", "/s1/a.php"), finding(findings.High, "/s2", "/s2/b.php")
	a.Key, b.Key = "modified", "modified"
	st := &State{Notified: map[string]Entry{
		a.MessageIdentity(): {Check: a.Check, Site: a.Site, First: first},
		b.MessageIdentity(): {Check: b.Check, Site: b.Site, First: first},
	}}
	// The check fails on /s2: its problem is converted when it is found again.
	failed := []findings.CheckError{{Check: b.Check, Site: "/s2"}}
	if ch := st.Diff([]findings.Finding{a}, nil, failed, time.Now()); !ch.Empty() {
		t.Errorf("first scan: %+v", ch)
	}
	if ch := st.Diff([]findings.Finding{a, b}, nil, nil, time.Now()); !ch.Empty() {
		t.Errorf("second scan: %+v", ch)
	}
	for _, f := range []findings.Finding{a, b} {
		if e := st.Notified[f.Identity()]; !e.First.Equal(first) || e.Severity != "high" {
			t.Errorf("entry: %+v", e)
		}
	}
	if len(st.Notified) != 2 {
		t.Errorf("state: %+v", st.Notified)
	}
	a.Severity = findings.Critical
	if ch := st.Diff([]findings.Finding{a, b}, nil, nil, time.Now()); len(ch.New) != 1 {
		t.Errorf("worse after the update: %+v", ch)
	}
}

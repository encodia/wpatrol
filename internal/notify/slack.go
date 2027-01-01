package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/encodia/wpatrol/internal/findings"
)

// Slack limits (https://docs.slack.dev/reference/block-kit/blocks/section-block,
// https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks).
// The message limits are kept well below Slack's, which shortens long
// messages behind "Show more" anyway.
const (
	slackMaxSectionText = 3000
	slackMaxAttachments = 10
	slackBudget         = 8000 // characters of attachment text per message
	slackMaxMessages    = 5
)

var slackColors = map[findings.Severity]string{
	findings.Critical: "#E53935",
	findings.High:     "#FB8C00",
	findings.Medium:   "#FDD835",
	findings.Low:      "#1E88E5",
	findings.Info:     "#9E9E9E",
}

const (
	slackColorOK      = "#43A047"
	slackColorWarning = "#FDD835"
)

// Slack posts messages to a Slack incoming webhook.
type Slack struct {
	WebhookURL string
	HTTP       *http.Client
}

func (s Slack) Name() string { return "slack" }

// slackPayload is a message with one colored attachment per site. The text
// is what notifications and clients without attachments show.
type slackPayload struct {
	Text        string            `json:"text"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
	UnfurlLinks bool              `json:"unfurl_links"`
	UnfurlMedia bool              `json:"unfurl_media"`
}

type slackAttachment struct {
	Color  string       `json:"color"`
	Blocks []slackBlock `json:"blocks"`
}

type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Elements []slackText `json:"elements,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (s Slack) Send(ctx context.Context, m Message) error {
	var bodies [][]byte
	for _, p := range s.payloads(m) {
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		bodies = append(bodies, body)
	}
	// Incoming webhooks accept about one message per second.
	return webhook{name: "slack", url: s.WebhookURL, client: s.HTTP}.send(ctx, bodies, 1100*time.Millisecond)
}

// slackEscape keeps text from a site from becoming links or mentions
// (<!channel>, <@user>), and from opening code spans.
var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'")

func slackEscape(s string) string { return slackEscaper.Replace(s) }

var slackMarkup = markup{
	bold:   func(s string) string { return "*" + s + "*" },
	code:   func(s string) string { return "`" + slackEscape(s) + "`" },
	escape: slackEscape,
	length: utf8.RuneCountInString,
}

// slackSection is an attachment with a title and a text.
func slackSection(color, title, text string) slackAttachment {
	body := slackMarkup.bold(slackEscape(title))
	if text != "" {
		body += "\n" + text
	}
	return slackAttachment{Color: color, Blocks: []slackBlock{{
		Type: "section",
		Text: &slackText{Type: "mrkdwn", Text: truncateRunes(body, slackMaxSectionText)},
	}}}
}

// slackFooter adds the signature under an attachment.
func slackFooter(a *slackAttachment, m Message) {
	a.Blocks = append(a.Blocks, slackBlock{Type: "context", Elements: []slackText{{Type: "mrkdwn", Text: slackEscape(m.signature(" · "))}}})
}

func slackColor(t tone) string {
	switch {
	case t.ok:
		return slackColorOK
	case t.warning:
		return slackColorWarning
	}
	return slackColors[t.severity]
}

// payloads splits a message into as many Slack messages as needed (at most
// slackMaxMessages).
func (s Slack) payloads(m Message) []slackPayload {
	single := func(icon, title, color, text string) []slackPayload {
		a := slackSection(color, title, text)
		slackFooter(&a, m)
		return []slackPayload{{Text: icon + " *wpatrol* · " + slackEscape(m.Headline()), Attachments: []slackAttachment{a}}}
	}
	if m.Test {
		return single("✅", "Notifications are working", slackColorOK,
			"This channel will receive wpatrol alerts from *"+slackEscape(m.Server)+"*.")
	}
	if u := m.Update; u != nil {
		icon, title, text, t := updateText(m, *u, slackMarkup)
		return single(icon, title, slackColor(t), text)
	}
	if sum := m.Summary; sum != nil {
		status, t, text := summaryText(m, *sum, slackMarkup)
		return single("📊", status+" "+m.Server, slackColor(t), text)
	}

	// One attachment per site, plus one for the resolved problems.
	var atts []slackAttachment
	for _, g := range m.bySite() {
		atts = append(atts, slackSection(slackColor(siteTone(g)), "📁 "+g.Name, siteText(g, slackMarkup, m.fullReport())))
	}
	if m.Resolved > 0 {
		atts = append(atts, slackSection(slackColorOK, fmt.Sprintf("✅ %d problem(s) resolved", m.Resolved),
			"Previously reported problems that are no longer found."))
	}

	icon := headlineIcon(m)
	more := func(n int) slackAttachment {
		return slackSection(slackColorWarning, fmt.Sprintf("…and %d more site(s)", n), "Run "+slackMarkup.code(m.fullReport())+" on the server for the full report.")
	}
	var out []slackPayload
	cur := slackPayload{Text: icon + " *wpatrol* · " + slackEscape(m.Headline())}
	size := 0
	for i, a := range atts {
		as := attachmentSize(a)
		if len(cur.Attachments) == slackMaxAttachments-1 || (len(cur.Attachments) > 0 && size+as > slackBudget) {
			if len(out) == slackMaxMessages-1 {
				cur.Attachments = append(cur.Attachments, more(len(atts)-i))
				break
			}
			out = append(out, cur)
			cur, size = slackPayload{Text: fmt.Sprintf("%s *wpatrol* · %s (continued)", icon, slackEscape(m.Server))}, 0
		}
		cur.Attachments = append(cur.Attachments, a)
		size += as
	}
	out = append(out, cur)
	for i := range out {
		if n := len(out[i].Attachments); n > 0 {
			slackFooter(&out[i].Attachments[n-1], m)
		}
	}
	return out
}

func attachmentSize(a slackAttachment) int {
	n := 0
	for _, b := range a.Blocks {
		if b.Text != nil {
			n += utf8.RuneCountInString(b.Text.Text)
		}
		for _, e := range b.Elements {
			n += utf8.RuneCountInString(e.Text)
		}
	}
	return n
}

// truncateRunes shortens s to at most max characters, marking the cut.
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

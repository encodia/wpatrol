package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/encodia/wpatrol/internal/findings"
)

// Discord limits (https://discord.com/developers/docs/resources/message).
const (
	discordMaxEmbeds      = 10
	discordMaxTitle       = 256
	discordMaxDescription = 4096
	discordMaxTotal       = 6000 // all embed text in one message
	// discordBudget leaves a safety margin below discordMaxTotal.
	discordBudget = 5500
	// discordMaxMessages caps how many messages one report is split into.
	discordMaxMessages = 5
)

var discordColors = map[findings.Severity]int{
	findings.Critical: 0xE53935,
	findings.High:     0xFB8C00,
	findings.Medium:   0xFDD835,
	findings.Low:      0x1E88E5,
	findings.Info:     0x9E9E9E,
}

const (
	discordColorOK      = 0x43A047
	discordColorWarning = 0xFDD835
)

// Discord posts messages to a Discord webhook.
type Discord struct {
	WebhookURL string
	HTTP       *http.Client
}

func (d Discord) Name() string { return "discord" }

type discordPayload struct {
	Username        string           `json:"username"`
	Content         string           `json:"content"`
	Embeds          []discordEmbed   `json:"embeds,omitempty"`
	AllowedMentions *discordMentions `json:"allowed_mentions"`
}

type discordEmbed struct {
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Footer      *discordFooter `json:"footer,omitempty"`
}

type discordFooter struct {
	Text string `json:"text"`
}

// discordMentions with no parse types stops paths or messages from pinging
// @everyone or roles.
type discordMentions struct {
	Parse []string `json:"parse"`
}

func (d Discord) Send(ctx context.Context, m Message) error {
	var bodies [][]byte
	for _, p := range d.payloads(m) {
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		bodies = append(bodies, body)
	}
	// Webhooks accept a few messages per second: stay well below.
	return webhook{name: "discord", url: d.WebhookURL, client: d.HTTP}.send(ctx, bodies, 700*time.Millisecond)
}

// payloads splits a message into as many Discord messages as needed (at most
// discordMaxMessages), each within Discord's limits. Sizes are counted in
// UTF-16 code units, as Discord does: an emoji counts 2.
func (d Discord) payloads(m Message) []discordPayload {
	newPayload := func() discordPayload {
		return discordPayload{Username: "wpatrol", AllowedMentions: &discordMentions{Parse: []string{}}}
	}
	footer := &discordFooter{Text: m.signature(" · ")}

	if m.Test {
		p := newPayload()
		p.Content = "✅ **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{{
			Title:       "Notifications are working",
			Description: "This channel will receive wpatrol alerts from **" + m.Server + "**.",
			Color:       discordColorOK,
			Footer:      footer,
		}}
		return []discordPayload{p}
	}
	if u := m.Update; u != nil {
		icon, title, text, t := updateText(m, *u, discordMarkup)
		p := newPayload()
		p.Content = icon + " **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{{
			Title:       truncateUTF16(title, discordMaxTitle),
			Description: truncateUTF16(text, discordMaxDescription),
			Color:       discordColor(t),
			Footer:      footer,
		}}
		return []discordPayload{p}
	}
	if sum := m.Summary; sum != nil {
		p := newPayload()
		p.Content = "📊 **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{summaryEmbed(m, *sum, footer)}
		return []discordPayload{p}
	}

	// One embed per site, plus one for the resolved problems.
	var embeds []discordEmbed
	for _, g := range m.bySite() {
		embeds = append(embeds, siteEmbed(g, m.fullReport()))
	}
	if m.Resolved > 0 {
		embeds = append(embeds, discordEmbed{
			Title:       fmt.Sprintf("✅ %d problem(s) resolved", m.Resolved),
			Description: "Previously reported problems that are no longer found.",
			Color:       discordColorOK,
		})
	}

	icon := headlineIcon(m)

	// Pack the embeds into messages. Room is kept in every message for the
	// footer and, in the last allowed one, for a "more sites" note.
	reserve := embedSize(discordEmbed{Footer: footer}) + embedSize(moreEmbed(999, m.fullReport()))
	var out []discordPayload
	cur, size := newPayload(), 0
	cur.Content = icon + " **wpatrol** · " + escapeMarkdown(m.Headline())
	for i, e := range embeds {
		es := embedSize(e)
		if len(cur.Embeds) == discordMaxEmbeds-1 || size+es > discordBudget-reserve {
			if len(out) == discordMaxMessages-1 {
				cur.Embeds = append(cur.Embeds, moreEmbed(len(embeds)-i, m.fullReport()))
				break
			}
			out = append(out, cur)
			cur, size = newPayload(), 0
			cur.Content = fmt.Sprintf("%s **wpatrol** · %s (continued)", icon, escapeMarkdown(m.Server))
		}
		cur.Embeds = append(cur.Embeds, e)
		size += es
	}
	out = append(out, cur)
	for i := range out {
		if n := len(out[i].Embeds); n > 0 {
			out[i].Embeds[n-1].Footer = footer
		}
	}
	return out
}

// siteEmbed lists a site's new problems.
func siteEmbed(g siteGroup, fullReport string) discordEmbed {
	return discordEmbed{
		Title:       truncateUTF16("📁 "+g.Name, discordMaxTitle),
		Description: truncateUTF16(siteText(g, discordMarkup, fullReport), discordMaxDescription),
		Color:       discordColor(siteTone(g)),
	}
}

func moreEmbed(n int, fullReport string) discordEmbed {
	return discordEmbed{
		Title:       fmt.Sprintf("…and %d more site(s)", n),
		Description: "Run " + discordMarkup.code(fullReport) + " on the server for the full report.",
		Color:       discordColorWarning,
	}
}

// embedSize is what Discord counts towards the 6000 limit.
func embedSize(e discordEmbed) int {
	n := utf16Len(e.Title) + utf16Len(e.Description)
	if e.Footer != nil {
		n += utf16Len(e.Footer.Text)
	}
	return n
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// truncateUTF16 shortens s to at most max UTF-16 code units, marking the cut.
func truncateUTF16(s string, max int) string {
	if utf16Len(s) <= max {
		return s
	}
	const mark = "…"
	r := []rune(s)
	for len(r) > 0 && utf16Len(string(r))+utf16Len(mark) > max {
		r = r[:len(r)-1]
	}
	return string(r) + mark
}

var markdownEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "'", "|", `\|`, ">", `\>`)

func escapeMarkdown(s string) string { return markdownEscaper.Replace(s) }

var discordMarkup = markup{
	bold:   func(s string) string { return "**" + s + "**" },
	code:   func(s string) string { return "`" + strings.ReplaceAll(s, "`", "'") + "`" },
	escape: escapeMarkdown,
	length: utf16Len,
}

// summaryEmbed renders the periodic status report.
func summaryEmbed(m Message, sum Summary, footer *discordFooter) discordEmbed {
	status, t, text := summaryText(m, sum, discordMarkup)
	return discordEmbed{
		Title:       truncateUTF16(status+" "+m.Server, discordMaxTitle),
		Description: truncateUTF16(text, discordMaxDescription),
		Color:       discordColor(t),
		Footer:      footer,
	}
}

func discordColor(t tone) int {
	switch {
	case t.ok:
		return discordColorOK
	case t.warning:
		return discordColorWarning
	}
	return discordColors[t.severity]
}

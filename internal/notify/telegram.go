package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"
)

// Telegram limits (https://core.telegram.org/bots/api#sendmessage).
const (
	telegramMaxText = 4096 // characters (UTF-16 code units) after parsing
	// telegramBudget leaves room below the limit; it is checked on the
	// HTML source, which is longer than the parsed text.
	telegramBudget      = 3800
	telegramMaxMessages = 5
)

// TelegramAPI is the address of the Bot API.
const TelegramAPI = "https://api.telegram.org"

// Telegram sends messages to a chat (private chat, group or channel)
// through a bot.
type Telegram struct {
	BotToken string
	ChatID   string
	// ThreadID is the topic of a group with topics (0: none).
	ThreadID int
	HTTP     *http.Client
	// API replaces TelegramAPI in tests.
	API string
}

func (t Telegram) Name() string { return "telegram" }

type telegramMessage struct {
	ChatID      string           `json:"chat_id"`
	ThreadID    int              `json:"message_thread_id,omitempty"`
	Text        string           `json:"text"`
	ParseMode   string           `json:"parse_mode"`
	LinkPreview *telegramPreview `json:"link_preview_options"`
}

type telegramPreview struct {
	IsDisabled bool `json:"is_disabled"`
}

func (t Telegram) Send(ctx context.Context, m Message) error {
	var bodies [][]byte
	for _, text := range telegramTexts(m) {
		body, err := json.Marshal(telegramMessage{
			ChatID: t.ChatID, ThreadID: t.ThreadID, Text: text,
			ParseMode: "HTML", LinkPreview: &telegramPreview{IsDisabled: true},
		})
		if err != nil {
			return err
		}
		bodies = append(bodies, body)
	}
	api := t.API
	if api == "" {
		api = TelegramAPI
	}
	// The token is part of the address: webhook keeps it out of errors.
	// A bot can send about one message per second to a chat.
	url := api + "/bot" + t.BotToken + "/sendMessage"
	return webhook{name: "telegram", url: url, client: t.HTTP}.send(ctx, bodies, 1100*time.Millisecond)
}

// telegramEscape keeps text from a site from becoming HTML: tags, links or
// entities. Telegram's HTML has no other active syntax: mentions in a
// message from a bot notify nobody.
func telegramEscape(s string) string { return html.EscapeString(s) }

var telegramMarkup = markup{
	bold:   func(s string) string { return "<b>" + s + "</b>" },
	code:   func(s string) string { return "<code>" + telegramEscape(s) + "</code>" },
	escape: telegramEscape,
	length: utf16Len,
}

// telegramTexts renders a message as one or more Telegram messages (at
// most telegramMaxMessages), each within the length limit. Without colored
// attachments, sites are blocks headed by their name; the severities are
// in the emoji of every line.
func telegramTexts(m Message) []string {
	bold, esc := telegramMarkup.bold, telegramEscape
	signature := "<i>" + esc(m.signature(" · ")) + "</i>"
	header := func(icon string) string { return icon + " " + bold("wpatrol") + " · " + esc(m.Headline()) }
	single := func(icon, title, text string) []string {
		return []string{truncateTelegram(header(icon) + "\n\n" + bold(esc(title)) + "\n" + text + "\n\n" + signature)}
	}

	if m.Test {
		return single("✅", "Notifications are working", "This chat will receive wpatrol alerts from "+bold(esc(m.Server))+".")
	}
	if u := m.Update; u != nil {
		icon, title, text, _ := updateText(m, *u, telegramMarkup)
		return single(icon, title, text)
	}
	if sum := m.Summary; sum != nil {
		status, _, text := summaryText(m, *sum, telegramMarkup)
		return single("📊", status+" "+m.Server, text)
	}

	var blocks []string
	for _, g := range m.bySite() {
		blocks = append(blocks, bold("📁 "+esc(g.Name))+"\n"+siteText(g, telegramMarkup, m.fullReport()))
	}
	if m.Resolved > 0 {
		blocks = append(blocks, bold(fmt.Sprintf("✅ %d problem(s) resolved", m.Resolved))+"\nPreviously reported problems that are no longer found.")
	}

	icon := headlineIcon(m)
	more := func(n int) string {
		return bold(fmt.Sprintf("…and %d more site(s)", n)) + "\nRun " + telegramMarkup.code(m.fullReport()) + " on the server for the full report."
	}
	// Room is kept in every message for the signature and, in the last
	// allowed one, for the "more sites" note.
	reserve := utf16Len(signature) + utf16Len(more(999)) + 4
	var out []string
	cur := header(icon)
	for i, b := range blocks {
		if utf16Len(cur)+2+utf16Len(b) > telegramBudget-reserve {
			if len(out) == telegramMaxMessages-1 {
				cur += "\n\n" + more(len(blocks)-i)
				break
			}
			out = append(out, cur)
			cur = fmt.Sprintf("%s %s · %s (continued)", icon, bold("wpatrol"), esc(m.Server))
		}
		cur += "\n\n" + b
	}
	out = append(out, cur)
	for i := range out {
		out[i] = truncateTelegram(out[i] + "\n\n" + signature)
	}
	return out
}

// truncateTelegram is a last resort, not needed within the budget: a cut
// could split an HTML tag, so whole lines are dropped instead.
func truncateTelegram(s string) string {
	for utf16Len(s) > telegramMaxText {
		i := strings.LastIndex(s, "\n")
		if i <= 0 {
			return "wpatrol: message too long, run wpatrol scan on the server"
		}
		s = s[:i]
	}
	return s
}

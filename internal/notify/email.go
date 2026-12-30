package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Email sends messages through an SMTP server.
type Email struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       []string
	// Security is "starttls", "tls" or "none".
	Security string
	// TLSConfig is used for tests; nil means the system defaults.
	TLSConfig *tls.Config
}

func (e Email) Name() string { return "email" }

func (e Email) Send(ctx context.Context, m Message) error {
	msg, err := e.compose(m, time.Now())
	if err != nil {
		return err
	}
	if err := e.deliver(ctx, msg); err != nil {
		return fmt.Errorf("email: %w", err)
	}
	return nil
}

func (e Email) deliver(ctx context.Context, msg []byte) error {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	tlsCfg := e.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second}
	var conn net.Conn
	var err error
	if e.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	// Bound the whole SMTP conversation.
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(2 * time.Minute))
	}

	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()

	if e.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%s does not support STARTTLS (set security: tls or none)", addr)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if e.Username != "" {
		// smtp.PlainAuth refuses to send credentials over an unencrypted
		// connection unless the server is localhost.
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Host)); err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("recipient %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// compose builds the RFC 5322 message with a plain-text body.
func (e Email) compose(m Message, now time.Time) ([]byte, error) {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	if _, err := qp.Write([]byte(crlf(emailBody(m)))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}

	id := make([]byte, 12)
	rand.Read(id)
	domain := "wpatrol.local"
	if at := strings.LastIndex(e.From, "@"); at >= 0 {
		domain = e.From[at+1:]
	}

	var b bytes.Buffer
	header := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	header("From", e.From)
	header("To", strings.Join(e.To, ", "))
	header("Subject", mime.QEncoding.Encode("utf-8", "[wpatrol] "+m.Headline()))
	header("Date", now.Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	header("X-Mailer", "wpatrol "+m.Version)
	b.WriteString("\r\n")
	b.Write(body.Bytes())
	return b.Bytes(), nil
}

// emailBody renders the message as plain text, grouped by site.
func emailBody(m Message) string {
	var b strings.Builder
	if m.Test {
		fmt.Fprintf(&b, "This is a test notification from wpatrol on %s.\n\n", m.Server)
		b.WriteString("If you are reading it, email notifications are working.\n")
	} else if u := m.Update; u != nil {
		switch {
		case u.Done:
			fmt.Fprintf(&b, "%s was updated automatically from wpatrol %s to %s.\n\nIf something is wrong:\n\n    sudo wpatrol self-update --rollback\n", m.Server, u.Installed, u.Latest)
		case u.Failed != "":
			fmt.Fprintf(&b, "The automatic update of %s to wpatrol %s failed: %s\n\n%s still runs %s. The update is tried again every day; to install it by hand:\n\n    sudo wpatrol self-update\n", m.Server, u.Latest, u.Failed, m.Server, u.Installed)
		case u.Manual != "":
			fmt.Fprintf(&b, "wpatrol %s is available; %s runs %s.\n\nIt is not installed automatically (update.auto: %s): read the release notes, then update with:\n\n    sudo wpatrol self-update\n", u.Latest, m.Server, u.Installed, u.Manual)
		default:
			fmt.Fprintf(&b, "wpatrol %s is available; %s runs %s.\n\nUpdate with:\n\n    sudo wpatrol self-update\n", u.Latest, m.Server, u.Installed)
		}
	} else if sum := m.Summary; sum != nil {
		updateText, _ := sum.UpdateLine(m.Version)
		fmt.Fprintf(&b, "%s\n\n%s\n", m.Headline(), updateText)
		fmt.Fprintf(&b, "%d site(s) checked, last scan %s", sum.Sites, sum.Scan.Format("2006-01-02 15:04"))
		if sum.Unchecked > 0 {
			fmt.Fprintf(&b, ", %d check(s) could not run\n", sum.Unchecked)
		} else {
			b.WriteString(", complete\n")
		}
		if sum.Skipped > 0 {
			fmt.Fprintf(&b, "%d path(s) not scanned\n", sum.Skipped)
		}
		if sum.Excluded > 0 {
			fmt.Fprintf(&b, "%d check(s) excluded by the configuration (skip)\n", sum.Excluded)
		}
		if sum.BelowLevel > 0 {
			fmt.Fprintf(&b, "%d finding(s) below level %d, not listed: %s --level max shows them\n", sum.BelowLevel, m.Level, m.fullReport())
		}
		if len(sum.Open) > 0 {
			fmt.Fprintf(&b, "\nOpen problems (%s):\n", countSummary(sum.Open))
			for _, f := range sum.Open {
				name := m.Names[f.Site]
				if name == "" {
					name = f.Site
				}
				fmt.Fprintf(&b, "  %s %-8s  %s: %s\n", severityEmoji[f.Severity], strings.ToUpper(f.Severity.String()), name, f.Message)
				if f.Path != "" {
					fmt.Fprintf(&b, "               %s\n", f.Path)
				}
			}
		} else {
			b.WriteString("\nNo open problems.\n")
		}
		b.WriteString("\nIf this summary stops arriving, wpatrol is no longer running on this server.\n")
	} else {
		b.WriteString(m.Headline() + "\n")
		for _, g := range m.bySite() {
			if g.WebRoot == "" {
				fmt.Fprintf(&b, "\n== %s\n", g.Name)
			} else {
				fmt.Fprintf(&b, "\n== %s (%s)\n", g.Name, g.WebRoot)
			}
			for _, f := range g.Findings {
				fmt.Fprintf(&b, "  %s %-8s  %s\n", severityEmoji[f.Severity], strings.ToUpper(f.Severity.String()), f.Message)
				if f.Path != "" {
					fmt.Fprintf(&b, "               %s\n", f.Path)
				}
			}
			for _, ce := range g.Errors {
				fmt.Fprintf(&b, "  ⚠️ NOT CHECKED  [%s] %s\n", ce.Check, ce.Message)
			}
		}
		if m.Resolved > 0 {
			fmt.Fprintf(&b, "\n✅ %d previously reported problem(s) are no longer found.\n", m.Resolved)
		}
		fmt.Fprintf(&b, "\nOnly new problems are listed. Run `%s` on the server for the full report.\n", m.fullReport())
	}
	fmt.Fprintf(&b, "\n-- \n%s\n", m.signature(", "))
	return b.String()
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

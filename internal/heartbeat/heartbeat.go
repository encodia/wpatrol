// Package heartbeat tells an external monitor that the scheduled scan ran:
// a "dead man's switch". When the monitor stops hearing from a server
// (server down, timer broken, wpatrol crashing), it raises the alert that
// wpatrol itself can no longer send.
//
// It works with any service that is pinged with a URL: Uptime Kuma (Push
// monitors), healthchecks.io, Cronitor, Better Stack and others.
package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Result is the outcome of a scan, as told to the monitor.
type Result struct {
	// Failed is true when wpatrol could not do its job: the scan or the
	// notifications failed. Findings on the sites are not a failure.
	Failed bool
	// Message is a short description, for the {message} placeholder.
	Message  string
	Duration time.Duration
}

// Config is where to send the heartbeat.
type Config struct {
	// URL is requested after every successful scan.
	URL string
	// FailURL is requested after a failed scan. Without it a failed scan
	// is reported through URL when it holds {status}, otherwise not at all:
	// the missing heartbeat raises the alert.
	FailURL string
}

// Placeholders replaced in the URLs, with their values escaped for a query.
const (
	PlaceholderStatus   = "{status}"      // up or down
	PlaceholderMessage  = "{message}"     // short description of the scan
	PlaceholderDuration = "{duration_ms}" // duration of the scan in milliseconds
)

// retryDelay is the wait before the second attempt.
var retryDelay = 3 * time.Second

// maxMessage keeps URLs short: some services cap their length.
const maxMessage = 200

// Target returns the URL to request for a result, "" when nothing is sent.
func (c Config) Target(r Result) string {
	u := c.URL
	if r.Failed {
		switch {
		case c.FailURL != "":
			u = c.FailURL
		case !strings.Contains(c.URL, PlaceholderStatus):
			return ""
		}
	}
	status := "up"
	if r.Failed {
		status = "down"
	}
	msg := r.Message
	if runes := []rune(msg); len(runes) > maxMessage {
		msg = string(runes[:maxMessage-1]) + "…"
	}
	return strings.NewReplacer(
		PlaceholderStatus, status,
		PlaceholderMessage, url.QueryEscape(msg),
		PlaceholderDuration, strconv.FormatInt(r.Duration.Milliseconds(), 10),
	).Replace(u)
}

// Send requests the URL for the result, retrying once. The URL is a secret
// (it lets anyone report for this server) and never appears in errors.
func Send(ctx context.Context, client *http.Client, c Config, r Result) error {
	target := c.Target(r)
	if target == "" {
		return nil
	}
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(retryDelay):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err = get(ctx, client, target); err == nil {
			return nil
		}
	}
	return err
}

func get(ctx context.Context, client *http.Client, target string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("heartbeat: invalid URL")
	}
	req.Header.Set("User-Agent", "wpatrol")
	resp, err := client.Do(req)
	if err != nil {
		// The error of the client holds the URL: keep only its cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("heartbeat: request failed: %s", strings.ReplaceAll(err.Error(), target, "<heartbeat URL>"))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat: HTTP %d", resp.StatusCode)
	}
	// Uptime Kuma answers 200 with {"ok":false,"msg":"..."} for an unknown
	// or paused monitor.
	var reply struct {
		OK  *bool  `json:"ok"`
		Msg string `json:"msg"`
	}
	if json.Unmarshal(body, &reply) == nil && reply.OK != nil && !*reply.OK {
		return fmt.Errorf("heartbeat: refused by the monitor: %s", reply.Msg)
	}
	return nil
}

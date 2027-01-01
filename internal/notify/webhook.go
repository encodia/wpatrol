package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// webhook posts JSON messages to a chat webhook (Discord, Slack). Its URL
// contains the access token and never appears in errors.
type webhook struct {
	name   string
	url    string
	client *http.Client
}

// send posts the bodies in order, waiting gap between them to respect the
// rate limit of the service.
func (w webhook) send(ctx context.Context, bodies [][]byte, gap time.Duration) error {
	for i, body := range bodies {
		if i > 0 {
			select {
			case <-time.After(gap):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := w.postWithRetry(ctx, body); err != nil {
			return err
		}
	}
	return nil
}

// postWithRetry retries once when the service asks to slow down.
func (w webhook) postWithRetry(ctx context.Context, body []byte) error {
	for attempt := 0; ; attempt++ {
		retry, err := w.post(ctx, body)
		if err == nil || retry <= 0 || attempt == 1 {
			return err
		}
		select {
		case <-time.After(retry):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// post sends one body; on HTTP 429 it returns how long to wait.
func (w webhook) post(ctx context.Context, body []byte) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("%s: invalid webhook URL", w.name)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%s: request failed: %v", w.name, redact(err, w.url))
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := time.Second
		s, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64)
		if err != nil {
			// Telegram gives the wait in the body.
			var reply apiReply
			if json.Unmarshal(msg, &reply) == nil && reply.Parameters.RetryAfter > 0 {
				s, err = float64(reply.Parameters.RetryAfter), nil
			}
		}
		if err == nil && s > 0 && s <= 30 {
			wait = time.Duration(s * float64(time.Second))
		}
		return wait, fmt.Errorf("%s: rate limited (HTTP 429)", w.name)
	default:
		text := strings.TrimSpace(string(msg))
		var reply apiReply
		if json.Unmarshal(msg, &reply) == nil && reply.Description != "" {
			text = reply.Description
		}
		return 0, fmt.Errorf("%s: HTTP %d: %s", w.name, resp.StatusCode, strings.ReplaceAll(text, w.url, "<webhook>"))
	}
}

// apiReply is the error of APIs that answer in JSON (Telegram).
type apiReply struct {
	Description string `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func redact(err error, secret string) string {
	return strings.ReplaceAll(err.Error(), secret, "<webhook>")
}

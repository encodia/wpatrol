package heartbeat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() { retryDelay = 10 * time.Millisecond }

func TestTarget(t *testing.T) {
	ok := Result{Message: "12 site(s), 3 finding(s)", Duration: 41500 * time.Millisecond}
	bad := Result{Failed: true, Message: "notification failed: discord: HTTP 500 & more", Duration: time.Second}
	kuma := Config{URL: "https://kuma.example.com/api/push/T?status={status}&msg={message}&ping={duration_ms}"}
	hc := Config{URL: "https://hc-ping.com/U", FailURL: "https://hc-ping.com/U/fail"}
	plain := Config{URL: "https://hc-ping.com/U"}
	cases := []struct {
		c    Config
		r    Result
		want string
	}{
		{kuma, ok, "https://kuma.example.com/api/push/T?status=up&msg=12+site%28s%29%2C+3+finding%28s%29&ping=41500"},
		{kuma, bad, "https://kuma.example.com/api/push/T?status=down&msg=notification+failed%3A+discord%3A+HTTP+500+%26+more&ping=1000"},
		{hc, ok, "https://hc-ping.com/U"},
		{hc, bad, "https://hc-ping.com/U/fail"},
		// Nowhere to report a failure: nothing is sent.
		{plain, bad, ""},
	}
	for _, c := range cases {
		if got := c.c.Target(c.r); got != c.want {
			t.Errorf("Target(%+v, %+v)\n got %s\nwant %s", c.c, c.r, got, c.want)
		}
	}
	long := Result{Message: strings.Repeat("x", 1000)}
	if got := kuma.Target(long); len(got) > 400 {
		t.Errorf("message not shortened: %d characters", len(got))
	}
}

func TestSend(t *testing.T) {
	var mu sync.Mutex
	var got []string
	fail := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail > 0 {
			fail--
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		got = append(got, r.URL.RequestURI())
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := Config{URL: srv.URL + "/api/push/T?status={status}&msg={message}"}
	if err := Send(context.Background(), srv.Client(), c, Result{Message: "ok"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "/api/push/T?status=up&msg=ok" {
		t.Errorf("expected one request after the retry, got %v", got)
	}
}

func TestSendErrors(t *testing.T) {
	// Uptime Kuma refuses an unknown or paused monitor with 200 and ok false.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":false,"msg":"Monitor not found or not active."}`))
	}))
	defer srv.Close()
	err := Send(context.Background(), srv.Client(), Config{URL: srv.URL + "/api/push/SECRET"}, Result{})
	if err == nil || !strings.Contains(err.Error(), "Monitor not found") || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("unexpected error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = Send(ctx, &http.Client{Timeout: time.Second}, Config{URL: "http://127.0.0.1:1/ping/SECRET"}, Result{})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("the URL must not appear in errors: %v", err)
	}
}

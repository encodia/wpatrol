package cli

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/heartbeat"
)

// heartbeatResult describes a scan for the monitor. failure is why wpatrol
// could not do its job, "" when it did.
func heartbeatResult(rep checks.Report, failure string, d time.Duration) heartbeat.Result {
	if failure != "" {
		return heartbeat.Result{Failed: true, Message: failure, Duration: d}
	}
	parts := []string{fmt.Sprintf("%d site(s)", len(rep.Sites)), fmt.Sprintf("%d finding(s)", len(rep.Findings))}
	if n := len(rep.Errors); n > 0 {
		parts = append(parts, fmt.Sprintf("%d check(s) could not run", n))
	}
	return heartbeat.Result{Message: strings.Join(parts, ", "), Duration: d}
}

// sendHeartbeat tells the monitor about the scan. A heartbeat that cannot
// be sent is reported but does not change the outcome of the scan: the
// monitor raises the alert when it stops arriving.
func sendHeartbeat(ctx context.Context, cmd *cobra.Command, cfg *config.Config, r heartbeat.Result) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := heartbeat.Config{URL: cfg.Heartbeat.URL, FailURL: cfg.Heartbeat.FailURL}
	err := heartbeat.Send(ctx, &http.Client{Timeout: 10 * time.Second}, c, r)
	if err != nil {
		_, errOut := styles(cmd)
		fmt.Fprintln(cmd.ErrOrStderr(), errOut.paint(ansiRed, err.Error()))
	}
	return err
}

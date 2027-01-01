package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
)

func TestPrintTimings(t *testing.T) {
	timings := []checks.Timing{
		{Check: "vulnerabilities", Duration: 300 * time.Millisecond},
		{Check: "core-integrity", Site: "/srv/a", Duration: 2 * time.Second},
		{Check: "core-integrity", Site: "/srv/b", Duration: 500 * time.Millisecond},
		{Check: "uploads-php", Site: "/srv/a", Duration: 100 * time.Millisecond},
		{Check: "uploads-php", Site: "/srv/b", Duration: 4 * time.Second},
	}
	var b bytes.Buffer
	printTimings(&b, style{}, timings, 7*time.Second)
	out := b.String()
	for _, want := range []string{
		"Timings (scan: 7s)",
		"slowest: /srv/b 4s, /srv/a 100ms",
		"slowest: /srv/a 2s, /srv/b 500ms",
		"Slowest sites:\n      4.5s  /srv/b\n      2.1s  /srv/a\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// Sorted by total time: uploads-php, core-integrity, vulnerabilities.
	if u, c, v := strings.Index(out, "uploads-php"), strings.Index(out, "core-integrity"), strings.Index(out, "vulnerabilities"); !(u < c && c < v) {
		t.Errorf("checks not sorted by time:\n%s", out)
	}
}

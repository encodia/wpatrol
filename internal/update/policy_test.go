package update

import (
	"testing"
	"time"
)

func TestPolicyAllows(t *testing.T) {
	cases := []struct {
		p               Policy
		current, latest string
		want            bool
	}{
		{Patch, "v0.12.2", "v0.12.3", true},
		{Patch, "v0.12.2", "v0.13.0", false},
		{Patch, "v0.12.2", "v1.0.0", false},
		{Minor, "v0.12.2", "v0.13.0", true},
		{Minor, "v0.12.2", "v1.0.0", false},
		{Minor, "v1.2.0", "v1.3.1", true},
		{All, "v0.12.2", "v1.0.0", true},
		{All, "v1.0.0", "v1.0.0", false}, // not newer
		{All, "v1.0.1", "v1.0.0", false}, // never downgrade
		{All, "dev", "v1.0.0", false},    // development builds stay
		{Off, "v0.12.2", "v0.12.3", false},
	}
	for _, c := range cases {
		if got := c.p.Allows(c.current, c.latest); got != c.want {
			t.Errorf("%s: %s → %s = %v, want %v", c.p, c.current, c.latest, got, c.want)
		}
	}
	if _, err := ParsePolicy("weekly"); err == nil {
		t.Error("an unknown policy must be an error")
	}
	if p, err := ParsePolicy(" Patch "); err != nil || p != Patch {
		t.Errorf("ParsePolicy: %v %v", p, err)
	}
}

func TestParseDelay(t *testing.T) {
	for in, want := range map[string]time.Duration{"": DefaultDelay, "0": 0, "2d": 48 * time.Hour, "12h": 12 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := ParseDelay(in); err != nil || got != want {
			t.Errorf("ParseDelay(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"-1h", "two days", "2w", "-1d"} {
		if _, err := ParseDelay(bad); err == nil {
			t.Errorf("ParseDelay(%q) must fail", bad)
		}
	}
}

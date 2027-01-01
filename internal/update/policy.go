package update

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Policy says which releases are installed automatically.
type Policy string

const (
	// Off: no automatic update (the default).
	Off Policy = "off"
	// Patch: fixes of the installed minor version (0.12.2 → 0.12.3).
	Patch Policy = "patch"
	// Minor: any release of the installed major version (1.2 → 1.3);
	// before 1.0 this includes 0.12 → 0.13, which may change the
	// configuration or the behaviour.
	Minor Policy = "minor"
	// All: every newer release, major versions included.
	All Policy = "all"
)

// ParsePolicy reads a policy; "" is Off.
func ParsePolicy(s string) (Policy, error) {
	switch p := Policy(strings.ToLower(strings.TrimSpace(s))); p {
	case "", Off:
		return Off, nil
	case Patch, Minor, All:
		return p, nil
	}
	return "", fmt.Errorf("%q is not off, patch, minor or all", s)
}

// Allows reports whether the policy installs release latest over current.
// Older or equal releases and development builds are never installed.
func (p Policy) Allows(current, latest string) bool {
	c, okC := parse(current)
	l, okL := parse(latest)
	if !okC || !okL || !Newer(latest, current) {
		return false
	}
	switch p {
	case Patch:
		return l[0] == c[0] && l[1] == c[1]
	case Minor:
		return l[0] == c[0]
	case All:
		return true
	}
	return false
}

// DefaultDelay is how long a release must have been published before it
// is installed automatically.
const DefaultDelay = 48 * time.Hour

// ParseDelay reads a delay: a Go duration ("12h", "90m"), a number of days
// ("2d") or "0". "" is DefaultDelay.
func ParseDelay(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return DefaultDelay, nil
	case s == "0":
		return 0, nil
	case strings.HasSuffix(s, "d"):
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err == nil && n >= 0 && n <= 365 {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	default:
		if d, err := time.ParseDuration(s); err == nil && d >= 0 {
			return d, nil
		}
	}
	return 0, fmt.Errorf("%q is not a delay such as 0, 12h or 2d", s)
}

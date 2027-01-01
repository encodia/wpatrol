package checks

import (
	"strings"
	"testing"
)

func TestURLChanges(t *testing.T) {
	approved := map[string]string{"1/home": "https://shop.example.com", "1/siteurl": "https://shop.example.com", "3/home": "https://shop.example.com/it"}
	current := map[string]string{"1/home": "https://evil.example", "1/siteurl": "https://shop.example.com", "3/home": "https://shop.example.com/it", "4/home": "https://new.example.com"}
	got := URLChanges(approved, current, map[int64]string{1: "shop.example.com/", 3: "shop.example.com/it/"})
	if len(got) != 1 || got[0].Message != "home address (where visitors go) of site 1 (shop.example.com/) changed from https://shop.example.com to https://evil.example" {
		t.Errorf("changes: %q", got)
	}
	// Single site: no site number.
	got = URLChanges(map[string]string{"1/siteurl": "https://a"}, map[string]string{"1/siteurl": "https://b"}, map[int64]string{1: ""})
	if len(got) != 1 || !strings.HasPrefix(got[0].Message, "WordPress address (siteurl) changed from https://a to https://b") {
		t.Errorf("single site: %q", got)
	}
}

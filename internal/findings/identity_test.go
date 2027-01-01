package findings

import "testing"

func TestIdentity(t *testing.T) {
	f := Finding{Severity: High, Check: "c", Site: "/s", Path: "/s/p", Key: "k", Message: "3 things"}
	same := f
	same.Message, same.Severity = "4 things", Critical
	if f.Identity() != same.Identity() {
		t.Error("message and severity must not count")
	}
	for name, change := range map[string]func(*Finding){
		"check": func(f *Finding) { f.Check = "x" }, "site": func(f *Finding) { f.Site = "/x" },
		"path": func(f *Finding) { f.Path = "/s/x" }, "key": func(f *Finding) { f.Key = "x" },
	} {
		other := f
		change(&other)
		if other.Identity() == f.Identity() {
			t.Errorf("another %s is the same problem", name)
		}
	}
	// A deployment does not change the problem.
	r1 := Finding{Check: "c", Site: "/app/releases/1", Path: "/app/releases/1/x", Key: "k"}
	r2 := Finding{Check: "c", Site: "/app/releases/2", Path: "/app/releases/2/x", Key: "k"}
	if r1.Identity() != r2.Identity() {
		t.Error("the release must not count")
	}
	// Without a key, the message tells problems apart.
	a, b := Finding{Check: "c", Message: "a"}, Finding{Check: "c", Message: "b"}
	if a.Identity() == b.Identity() {
		t.Error("findings without a key must stay distinct")
	}
	// Once set, the ID wins: a report read from disk has no keys.
	fs := []Finding{f}
	Identify(fs)
	saved := fs[0]
	saved.Key = ""
	if saved.Identity() != f.Identity() {
		t.Error("the saved ID is not used")
	}
}

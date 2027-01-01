package findings

import (
	"crypto/sha256"
	"encoding/hex"
)

// Identity names a problem, the same from one scan to the next: what is
// already notified, or written as an event, is recognised by it. It is made
// of the check, the site, the path and Key, not of the message, whose
// numbers and wording change while the problem stays the same.
//
// A finding without a Key is identified by its message: better notified
// again than taken for another problem and never notified.
func (f Finding) Identity() string {
	if f.ID != "" {
		return f.ID
	}
	if f.Key == "" {
		return f.MessageIdentity()
	}
	site, path := Stable(f.Site, f.Path)
	return Fingerprint("problem", f.Check, site, path, f.Key)
}

// MessageIdentity is the identity used up to version 0.16, which included
// the message. States written by those versions still hold it.
func (f Finding) MessageIdentity() string {
	site, path := Stable(f.Site, f.Path)
	return Fingerprint("finding", f.Check, site, path, f.Message)
}

// Identity names a check that could not run on a site.
func (e CheckError) Identity() string {
	site, _ := Stable(e.Site, "")
	return Fingerprint("error", e.Check, site, e.Message)
}

// Identify sets the ID of the findings.
func Identify(fs []Finding) {
	for i := range fs {
		fs[i].ID = fs[i].Identity()
	}
}

// Known looks for the finding in a state kept by identity. An entry of an
// earlier version is moved to the current identity: an update of wpatrol
// does not notify everything again.
func Known[T any](state map[string]T, f Finding) (T, bool) {
	id := f.Identity()
	if v, ok := state[id]; ok {
		return v, true
	}
	old := f.MessageIdentity()
	v, ok := state[old]
	if ok {
		delete(state, old)
		state[id] = v
	}
	return v, ok
}

// Fingerprint is a short hash of parts.
func Fingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/wpdb"
)

// AdminUsers reports changes to the administrators of each site: new
// administrators, administrators removed, changed emails or logins, and
// roles that gain administrator-level permissions. A change stays reported
// until it is approved with `wpatrol admins approve`.
//
// The first check of a site records its administrators as the reference
// and reports them once, to be checked by a person.
type AdminUsers struct {
	store *admins.Store
	err   error
}

// NewAdminUsers returns the check, keeping approvals in env.StateDir.
func NewAdminUsers(env *Env) *AdminUsers {
	dir := ""
	if env != nil {
		dir = env.StateDir
	}
	s, err := admins.OpenStore(dir)
	return &AdminUsers{store: s, err: err}
}

func (c *AdminUsers) ID() string { return "admin-users" }

// Close saves the references recorded by first checks.
func (c *AdminUsers) Close() error {
	if c.store == nil {
		return nil
	}
	return c.store.Save()
}

// maxListed bounds the administrators named in one finding.
const maxListed = 10

func (c *AdminUsers) Run(ctx context.Context, site discovery.Site) ([]findings.Finding, error) {
	if c.err != nil {
		return nil, fmt.Errorf("cannot read the approved administrators: %w", c.err)
	}
	snap, err := ReadAdmins(ctx, site)
	if err != nil {
		return nil, err
	}
	add := func(sev findings.Severity, k kind, msg string) findings.Finding {
		return k.of(findings.Finding{Severity: sev, Check: c.ID(), Site: site.WebRoot, Message: msg})
	}
	siteKey := admins.Key(site)
	rec, ok := c.store.Get(siteKey)
	var out []findings.Finding
	switch {
	case !ok:
		c.store.Set(siteKey, admins.Record{Approved: snap, ApprovedAt: time.Now(), Initial: true})
		out = append(out, add(findings.Medium, adminsFirst, initialMessage(snap)))
	default:
		// References recorded before application passwords were checked
		// take the current ones: they are not new.
		if !rec.Approved.AppPasswordsKnown && snap.AppPasswordsKnown {
			rec.Approved.AppPasswords, rec.Approved.AppPasswordsKnown = snap.AppPasswords, true
			c.store.Set(siteKey, rec)
		}
		for _, ch := range admins.Diff(rec.Approved, snap) {
			out = append(out, add(ch.Severity, kind{key: ch.Key, title: ch.Title, reason: "Attackers create or change administrators to keep access to the site.", fix: approveFix(site.Name, treatAsAttack)}, ch.Message+" (approve with: wpatrol approve "+site.Name+")"))
		}
	}
	if f, ok := withoutTwoFactor(snap); ok {
		out = append(out, add(findings.Low, adminsTwoFA, f))
	}
	return out, nil
}

// withoutTwoFactor describes the administrators without two-factor
// authentication from a recognised plugin.
func withoutTwoFactor(s admins.Snapshot) (string, bool) {
	if !s.TwoFactorChecked {
		return "", false
	}
	seen := map[int64]bool{}
	var missing []string
	total := 0
	for _, a := range s.Sorted() {
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		total++
		if !s.TwoFactor[a.ID] {
			missing = append(missing, fmt.Sprintf("%q", a.Login))
		}
	}
	if len(missing) == 0 {
		return "", false
	}
	sort.Strings(missing)
	if len(missing) > maxListed {
		missing = append(missing[:maxListed:maxListed], fmt.Sprintf("and %d more", len(missing)-maxListed))
	}
	return fmt.Sprintf("%d of %d administrator(s) without two-factor authentication: %s. Administrator accounts are the target of password guessing and phishing (recognised: %s)",
		len(seen)-countTrue(s.TwoFactor, seen), total, strings.Join(missing, ", "), admins.TwoFactorPlugins), true
}

func countTrue(m map[int64]bool, among map[int64]bool) int {
	n := 0
	for id := range among {
		if m[id] {
			n++
		}
	}
	return n
}

func initialMessage(s admins.Snapshot) string {
	list := s.Sorted()
	var names []string
	for i, a := range list {
		if i == maxListed {
			names = append(names, fmt.Sprintf("and %d more", len(list)-maxListed))
			break
		}
		names = append(names, s.Describe(a))
	}
	if len(list) == 0 {
		return "first check: no administrators found (an installation without administrators is unusual: check it)"
	}
	return fmt.Sprintf("first check: %d administrator(s) recorded as the reference, check them once: %s", len(list), strings.Join(names, "; "))
}

// ReadAdmins reads the administrators of a site from its database.
func ReadAdmins(ctx context.Context, site discovery.Site) (admins.Snapshot, error) {
	creds, err := wpdb.ReadCredentials(site)
	if err != nil {
		return admins.Snapshot{}, fmt.Errorf("database settings: %w", err)
	}
	db, addr, err := wpdb.Open(ctx, creds)
	if err != nil {
		return admins.Snapshot{}, err
	}
	defer db.Close()
	snap, err := admins.Fetch(ctx, db, creds)
	if err != nil {
		return admins.Snapshot{}, fmt.Errorf("database at %s: %w", addr, err)
	}
	return snap, nil
}

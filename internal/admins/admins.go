// Package admins finds the users of a WordPress installation who can take
// it over (administrators, and users or roles with administrator-level
// permissions) and compares them with an approved reference.
package admins

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/encodia/wpatrol/internal/findings"
)

// dangerousCaps let a user run code on the server or create and promote
// users: whoever has one of them can take the site over.
var dangerousCaps = map[string]bool{
	"manage_options": true, "edit_users": true, "create_users": true, "promote_users": true,
	"install_plugins": true, "upload_plugins": true, "edit_plugins": true, "activate_plugins": true,
	"install_themes": true, "upload_themes": true, "edit_themes": true, "edit_files": true,
	"update_core": true, "unfiltered_upload": true,
	"manage_network": true, "manage_network_options": true, "manage_network_users": true,
	"manage_network_plugins": true, "manage_network_themes": true, "manage_sites": true,
}

// restrictedCaps are dangerous capabilities that a plugin restricts for
// its own role: WooCommerce lets shop managers edit only customers.
var restrictedCaps = map[string]map[string]bool{
	"shop_manager": {"edit_users": true},
}

// Admin is a user who can take a site over.
type Admin struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Email string `json:"email"`
	// Blog is the site of a multisite network (1 for a single site), 0 for
	// a network super admin.
	Blog int64 `json:"blog"`
	// Via says what makes the user an administrator: "role administrator",
	// "capability install_plugins"…
	Via []string `json:"via"`
}

// Snapshot is the set of administrators of an installation and the roles
// with administrator-level permissions.
type Snapshot struct {
	Admins map[string]Admin `json:"admins"`
	// Roles maps "blog/role" to the dangerous capabilities of the role.
	Roles map[string][]string `json:"roles"`
	// Blogs names the sites of a multisite network (domain and path).
	Blogs map[int64]string `json:"blogs,omitempty"`
	// AppPasswords lists the application passwords of each administrator
	// (by user ID): they give access to the REST API without the password
	// and survive a password change, a favourite way to keep access.
	AppPasswords map[string][]AppPassword `json:"app_passwords,omitempty"`
	// AppPasswordsKnown is false in references recorded before application
	// passwords were checked: they are then not compared.
	AppPasswordsKnown bool `json:"app_passwords_known,omitempty"`

	// TwoFactor tells which administrators (by user ID) have two-factor
	// authentication with a recognised plugin; not part of the reference.
	TwoFactor map[int64]bool `json:"-"`
	// TwoFactorChecked is set when TwoFactor could be read.
	TwoFactorChecked bool `json:"-"`
}

// AppPassword is an application password of a user.
type AppPassword struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Created int64  `json:"created"`
}

// TwoFactorPlugins are the plugins whose two-factor settings are
// recognised.
const TwoFactorPlugins = "Two Factor, Solid Security, WP 2FA, Wordfence Login Security"

func adminKey(blog, user int64) string {
	if blog == 0 {
		return "network/" + strconv.FormatInt(user, 10)
	}
	return strconv.FormatInt(blog, 10) + "/" + strconv.FormatInt(user, 10)
}

// Compute builds the snapshot from what was read from the database.
func Compute(raw *Raw) Snapshot {
	s := Snapshot{Admins: map[string]Admin{}, Roles: map[string][]string{}}
	if raw.Multisite {
		s.Blogs = map[int64]string{}
		for _, b := range raw.Blogs {
			s.Blogs[b.ID] = b.Name
		}
	}
	// Roles with administrator-level permissions, per blog.
	adminRoles := map[int64]map[string][]string{}
	for _, b := range raw.Blogs {
		adminRoles[b.ID] = map[string][]string{}
		for role, caps := range raw.Roles[b.ID] {
			if d := roleDangerous(role, caps); len(d) > 0 {
				adminRoles[b.ID][role] = d
				s.Roles[strconv.FormatInt(b.ID, 10)+"/"+role] = d
			}
		}
		// Without a readable role list, administrator still counts.
		if raw.Roles[b.ID] == nil {
			adminRoles[b.ID]["administrator"] = []string{"(all)"}
		}
	}
	for _, row := range raw.Caps {
		var via []string
		for key, val := range row.Caps {
			if !truthy(val) {
				continue
			}
			if _, ok := adminRoles[row.Blog][key]; ok {
				via = append(via, "role "+key)
			} else if _, isRole := raw.Roles[row.Blog][key]; !isRole && dangerousCaps[key] {
				via = append(via, "capability "+key)
			}
		}
		if len(via) == 0 {
			continue
		}
		u, ok := raw.Users[row.User]
		if !ok {
			continue // capabilities of a deleted user
		}
		sort.Strings(via)
		s.Admins[adminKey(row.Blog, row.User)] = Admin{ID: row.User, Login: u.Login, Email: u.Email, Blog: row.Blog, Via: via}
	}
	for _, id := range raw.SuperAdmins {
		if u, ok := raw.Users[id]; ok {
			s.Admins[adminKey(0, id)] = Admin{ID: id, Login: u.Login, Email: u.Email, Via: []string{"network super admin"}}
		}
	}
	// Application passwords and two-factor authentication of the
	// administrators only.
	s.AppPasswords, s.AppPasswordsKnown = map[string][]AppPassword{}, raw.AppPasswordsRead
	s.TwoFactor, s.TwoFactorChecked = map[int64]bool{}, raw.TwoFactorRead
	for _, a := range s.Admins {
		id := strconv.FormatInt(a.ID, 10)
		if aps := raw.AppPasswords[a.ID]; len(aps) > 0 {
			s.AppPasswords[id] = aps
		}
		if raw.TwoFactor[a.ID] {
			s.TwoFactor[a.ID] = true
		}
	}
	return s
}

// roleDangerous returns the dangerous capabilities granted by a role.
func roleDangerous(role string, caps map[string]bool) []string {
	var out []string
	for c, on := range caps {
		if on && dangerousCaps[c] && !restrictedCaps[role][c] {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != "" && x != "0"
	}
	return false
}

// Change is a difference from the approved snapshot.
type Change struct {
	Severity findings.Severity
	Message  string
	// Key tells the change from the others of the site (findings.Finding).
	Key string
	// Title is what to check, in a few words.
	Title string
}

// Diff lists what changed from the approved snapshot, most severe first.
func Diff(approved, current Snapshot) []Change {
	var out []Change
	names := current.Blogs
	if names == nil {
		names = approved.Blogs
	}
	where := func(a Admin) string { return location(a.Blog, names) }

	for k, a := range current.Admins {
		old, ok := approved.Admins[k]
		switch {
		case !ok && a.Blog == 0:
			out = append(out, Change{findings.High, fmt.Sprintf("new network super admin %s", who(a)), "new admin " + k + " " + a.Login, "Check the new network super admin"})
		case !ok:
			out = append(out, Change{findings.High, fmt.Sprintf("new administrator %s%s (%s)", who(a), where(a), strings.Join(a.Via, ", ")), "new admin " + k + " " + a.Login, "Check the new administrator"})
		default:
			if old.Login != a.Login {
				out = append(out, Change{findings.High, fmt.Sprintf("administrator %q renamed to %q%s", old.Login, a.Login, where(a)), "login " + k + " " + a.Login, "Check the new login of an administrator"})
			}
			if !strings.EqualFold(old.Email, a.Email) {
				out = append(out, Change{findings.High, fmt.Sprintf("email of administrator %q changed from %s to %s%s", a.Login, old.Email, a.Email, where(a)), "email " + k + " " + strings.ToLower(a.Email), "Check the new email of an administrator"})
			}
		}
	}
	for k, a := range approved.Admins {
		if _, ok := current.Admins[k]; ok {
			continue
		}
		what := "administrator removed or demoted"
		if a.Blog == 0 {
			what = "network super admin removed"
		}
		out = append(out, Change{findings.Medium, fmt.Sprintf("%s: %s%s", what, who(a), where(a)), "admin removed " + k, "Check the removal of an administrator"})
	}
	// New application passwords of administrators.
	if approved.AppPasswordsKnown && current.AppPasswordsKnown {
		users := map[string]Admin{}
		for _, a := range current.Admins {
			users[strconv.FormatInt(a.ID, 10)] = a
		}
		for id, aps := range current.AppPasswords {
			known := map[string]bool{}
			for _, ap := range approved.AppPasswords[id] {
				known[ap.UUID] = true
			}
			for _, ap := range aps {
				if known[ap.UUID] {
					continue
				}
				when := ""
				if ap.Created > 0 {
					when = ", created " + time.Unix(ap.Created, 0).Local().Format("2006-01-02 15:04")
				}
				out = append(out, Change{findings.High, fmt.Sprintf("new application password %q for administrator %s%s: it gives access without the password and survives a password change (delete it from the user's profile if nobody you know created it)",
					ap.Name, who(users[id]), when), "application password " + id + " " + ap.UUID, "Check the new application password"})
			}
		}
	}
	for k, caps := range current.Roles {
		blogID, role, _ := strings.Cut(k, "/")
		if role == "administrator" {
			continue
		}
		blog, _ := strconv.ParseInt(blogID, 10, 64)
		old, ok := approved.Roles[k]
		if !ok {
			out = append(out, Change{findings.High, fmt.Sprintf("role %q has administrator-level permissions now: %s%s", role, strings.Join(caps, ", "), location(blog, names)), "role " + k + " " + strings.Join(caps, ","), "Check a role with administrator permissions"})
			continue
		}
		if added := missingFrom(caps, old); len(added) > 0 {
			out = append(out, Change{findings.High, fmt.Sprintf("role %q gained administrator-level permissions: %s%s", role, strings.Join(added, ", "), location(blog, names)), "role " + k + " " + strings.Join(added, ","), "Check a role with new permissions"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Message < out[j].Message
	})
	return out
}

func who(a Admin) string {
	if a.Email == "" {
		return fmt.Sprintf("%q", a.Login)
	}
	return fmt.Sprintf("%q <%s>", a.Login, a.Email)
}

func location(blog int64, names map[int64]string) string {
	if blog <= 0 || names == nil {
		return ""
	}
	if n := names[blog]; n != "" {
		return fmt.Sprintf(" on site %d (%s)", blog, n)
	}
	return fmt.Sprintf(" on site %d", blog)
}

func missingFrom(list, other []string) []string {
	have := map[string]bool{}
	for _, o := range other {
		have[o] = true
	}
	var out []string
	for _, l := range list {
		if !have[l] {
			out = append(out, l)
		}
	}
	return out
}

// Sorted returns the administrators ordered by site, then login.
func (s Snapshot) Sorted() []Admin {
	out := make([]Admin, 0, len(s.Admins))
	for _, a := range s.Admins {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blog != out[j].Blog {
			return out[i].Blog < out[j].Blog
		}
		return out[i].Login < out[j].Login
	})
	return out
}

// Describe is a one-line description of an administrator, for listings.
func (s Snapshot) Describe(a Admin) string {
	if a.Blog == 0 {
		return who(a) + " (network super admin)"
	}
	return who(a) + location(a.Blog, s.Blogs) + " (" + strings.Join(a.Via, ", ") + ")"
}

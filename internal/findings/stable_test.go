package findings

import "testing"

func TestStable(t *testing.T) {
	cases := []struct{ site, path, wantSite, wantPath string }{
		{"/var/www/app/htdocs/releases/161/public", "/var/www/app/htdocs/releases/161/public/content/plugins/x/.env",
			"/var/www/app/htdocs/current/public", "/var/www/app/htdocs/current/public/content/plugins/x/.env"},
		{"/home/acme/webapps/shop/releases/17", "/home/acme/webapps/shop/releases/17/wp-config.php",
			"/home/acme/webapps/shop/current", "/home/acme/webapps/shop/current/wp-config.php"},
		{"/home/acme/webapps/shop/releases/17", "", "/home/acme/webapps/shop/current", ""},
		// Not a deployment: unchanged, even with a "releases" directory
		// inside the site.
		{"/var/www/blog", "/var/www/blog/wp-content/plugins/x/releases/1.0/a.php", "/var/www/blog", "/var/www/blog/wp-content/plugins/x/releases/1.0/a.php"},
		// A path outside the release (e.g. the shared directory) is kept.
		{"/srv/app/releases/3", "/srv/app/shared/.env", "/srv/app/current", "/srv/app/shared/.env"},
	}
	for _, c := range cases {
		s, p := Stable(c.site, c.path)
		if s != c.wantSite || p != c.wantPath {
			t.Errorf("Stable(%s, %s) = %s, %s", c.site, c.path, s, p)
		}
	}
}

package checks

import (
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
)

func TestIgnore(t *testing.T) {
	rep := Report{Findings: []findings.Finding{
		{Path: "/home/a/webapps/shop/wp-content/uploads/legacy/tool.php"},
		{Path: "/home/b/webapps/blog/wp-content/uploads/my-cache/x/y.php"},
		{Path: "/home/b/webapps/blog/wp-includes/load.php"},
		{Path: ""}, // summaries are never ignored
	}}
	Ignore(&rep, NormalizeIgnore([]string{
		"wp-content/uploads/my-cache/**",
		"/home/a/webapps/shop/wp-content/uploads/legacy/tool.php",
		"  ",
	}))
	if rep.Ignored != 2 || len(rep.Findings) != 2 || rep.Findings[0].Path != "/home/b/webapps/blog/wp-includes/load.php" {
		t.Errorf("unexpected result: ignored %d, kept %+v", rep.Ignored, rep.Findings)
	}
}

// In a deployed site, a pattern can name the path through current, which
// stays the same across deployments.
func TestIgnoreDeployedSite(t *testing.T) {
	site := "/var/www/app/htdocs/releases/161/public"
	rep := Report{Findings: []findings.Finding{
		{Site: site, Path: site + "/content/plugins/x/tests/.env"},
		{Site: site, Path: site + "/content/plugins/y/a.php"},
	}}
	Ignore(&rep, NormalizeIgnore([]string{"/var/www/app/htdocs/current/public/content/plugins/x/tests/.env"}))
	if rep.Ignored != 1 || len(rep.Findings) != 1 {
		t.Errorf("unexpected result: ignored %d, kept %+v", rep.Ignored, rep.Findings)
	}
}

func TestWithSeverity(t *testing.T) {
	rep := Report{Level: 3, Findings: []findings.Finding{
		{Severity: findings.Critical, Path: "/a"}, {Severity: findings.High, Path: "/b"}, {Severity: findings.Medium, Path: "/c"},
	}}
	high := WithSeverity(rep, findings.High)
	if len(high.Findings) != 2 || high.BelowSeverity != 1 || high.MinSeverity != "high" {
		t.Errorf("high: %+v", high)
	}
	if len(rep.Findings) != 3 || rep.BelowSeverity != 0 {
		t.Errorf("the report itself must not change: %+v", rep)
	}
	if crit := WithSeverity(rep, findings.Critical); len(crit.Findings) != 1 || crit.Findings[0].Path != "/a" {
		t.Errorf("critical: %+v", crit)
	}
}

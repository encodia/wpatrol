package findings

import (
	"path/filepath"
	"strings"
)

// Stable returns the site and path of a problem as they stay across
// deployments. A site deployed with Deployer or Capistrano lives in
// <app>/releases/<n>, and <n> changes at every deployment: the release is
// replaced by <app>/current, the link to the live release, so that a
// problem is not notified again as new (and the old one as resolved) at
// every deployment. Other sites and paths are returned unchanged.
func Stable(site, path string) (string, string) {
	release, current := releaseOf(site)
	if release == "" {
		return site, path
	}
	return swapPrefix(site, release, current), swapPrefix(path, release, current)
}

// releaseOf finds ".../releases/<n>" in a site directory and returns it
// with the matching ".../current".
func releaseOf(site string) (release, current string) {
	parts := strings.Split(filepath.ToSlash(site), "/")
	for i := len(parts) - 2; i > 0; i-- {
		if parts[i] == "releases" && parts[i+1] != "" {
			base := strings.Join(parts[:i], "/")
			return filepath.FromSlash(strings.Join(parts[:i+2], "/")), filepath.FromSlash(base + "/current")
		}
	}
	return "", ""
}

func swapPrefix(p, old, repl string) string {
	if p == old {
		return repl
	}
	if strings.HasPrefix(p, old+string(filepath.Separator)) {
		return repl + p[len(old):]
	}
	return p
}

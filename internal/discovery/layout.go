package discovery

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// contentCandidates are the names used for a content directory that sits
// beside the core (Bedrock uses "app", Radicle "content").
var contentCandidates = []string{"app", "content", "wp-content"}

// runCloudPath matches RunCloud's /home/<user>/webapps/<app> convention.
var runCloudPath = regexp.MustCompile(`(?:^|/)home/([^/]+)/webapps/([^/]+)(?:/|$)`)

// describe builds a Site from a core directory, inferring the layout from
// the files around it.
func describe(core string) Site {
	s := Site{CoreDir: core}
	s.Version, s.Locale = readVersion(core)
	if s.Version == "" {
		s.Warnings = append(s.Warnings, "could not read the WordPress version")
	}

	parent := filepath.Dir(core)

	if dirExists(filepath.Join(core, "wp-content")) {
		// Classic layout. WordPress also loads wp-config.php from one level
		// up, as long as that directory is not itself a WordPress core.
		s.Layout = LayoutClassic
		s.WebRoot, s.ProjectRoot = core, core
		s.ContentDir = filepath.Join(core, "wp-content")
		if cfg := filepath.Join(core, "wp-config.php"); fileExists(cfg) {
			s.ConfigFiles = append(s.ConfigFiles, cfg)
		} else if cfg := filepath.Join(parent, "wp-config.php"); fileExists(cfg) && !fileExists(filepath.Join(parent, "wp-settings.php")) {
			s.ConfigFiles = append(s.ConfigFiles, cfg)
		}
	} else if content := siblingContent(parent, core); content != "" {
		// Core in its own subdirectory, content beside it.
		s.WebRoot = parent
		s.ContentDir = content
		s.ProjectRoot = projectRoot(parent)
		s.Layout = composerFlavor(s.ProjectRoot, s.WebRoot)
		if cfg := filepath.Join(s.WebRoot, "wp-config.php"); fileExists(cfg) {
			s.ConfigFiles = append(s.ConfigFiles, cfg)
		}
		if env := filepath.Join(s.ProjectRoot, ".env"); fileExists(env) {
			s.ConfigFiles = append(s.ConfigFiles, env)
		}
	} else {
		s.Layout = LayoutClassic
		s.WebRoot, s.ProjectRoot = core, core
		s.Warnings = append(s.Warnings, "content directory not found")
	}

	if len(s.ConfigFiles) == 0 {
		s.Warnings = append(s.Warnings, "configuration file not found: database checks will not be possible")
	}

	if m := runCloudPath.FindStringSubmatch(filepath.ToSlash(s.WebRoot)); m != nil {
		s.Platform = "runcloud"
		s.Name = m[2]
	} else {
		s.Name = siteName(s.ProjectRoot)
	}
	s.Owner = ownerOf(s.WebRoot)
	return s
}

// genericDocroots are web root names that say nothing about the site; the
// parent directory name is used instead (e.g. example.com/public_html).
var genericDocroots = map[string]bool{
	"public_html": true, "htdocs": true, "httpdocs": true, "www": true,
	"html": true, "public": true, "web": true,
}

func siteName(dir string) string {
	// A release of Deployer or Capistrano (<app>/releases/<n>) is named
	// after the application, not after the release number.
	if release, base, ok := releaseDir(dir); ok && release == filepath.Clean(dir) {
		dir = base
	}
	name := filepath.Base(dir)
	if genericDocroots[name] {
		if parent := filepath.Base(filepath.Dir(dir)); parent != "/" && parent != "." {
			return parent
		}
	}
	return name
}

func siblingContent(parent, core string) string {
	for _, name := range contentCandidates {
		dir := filepath.Join(parent, name)
		if dir != core && isContentDir(dir) {
			return dir
		}
	}
	return ""
}

// projectRoot returns the directory holding composer.json: the web root's
// parent (Bedrock, Radicle) or the web root itself.
func projectRoot(webRoot string) string {
	if up := filepath.Dir(webRoot); fileExists(filepath.Join(up, "composer.json")) {
		return up
	}
	return webRoot
}

func composerFlavor(projectRoot, webRoot string) Layout {
	switch {
	case fileExists(filepath.Join(projectRoot, "bedrock", "application.php")),
		filepath.Base(webRoot) == "public" && composerRequires(projectRoot, "roots/acorn"):
		return LayoutRadicle
	case fileExists(filepath.Join(projectRoot, "config", "application.php")):
		return LayoutBedrock
	default:
		return LayoutComposer
	}
}

func composerRequires(projectRoot, pkg string) bool {
	f, err := os.Open(filepath.Join(projectRoot, "composer.json"))
	if err != nil {
		return false
	}
	defer f.Close()
	var c struct {
		Require map[string]string `json:"require"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&c); err != nil {
		return false
	}
	_, ok := c.Require[pkg]
	return ok
}

var (
	reWPVersion = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]+)['"]`)
	reWPLocale  = regexp.MustCompile(`\$wp_local_package\s*=\s*['"]([^'"]+)['"]`)
)

// readVersion parses wp-includes/version.php as text (it is never executed).
func readVersion(core string) (version, locale string) {
	f, err := os.Open(filepath.Join(core, "wp-includes", "version.php"))
	if err != nil {
		return "", ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", ""
	}
	if m := reWPVersion.FindSubmatch(data); m != nil {
		version = string(m[1])
	}
	if m := reWPLocale.FindSubmatch(data); m != nil {
		locale = string(m[1])
	}
	return version, locale
}

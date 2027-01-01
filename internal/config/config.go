// Package config loads wpatrol's configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"go.yaml.in/yaml/v3"

	"github.com/encodia/wpatrol/internal/findings"
	"github.com/encodia/wpatrol/internal/update"
)

// DefaultPath is where the configuration is read from when --config is not
// given and wpatrol runs as root.
const DefaultPath = "/etc/wpatrol/config.yaml"

// DefaultStateDir holds what wpatrol remembers between runs, as root.
const DefaultStateDir = "/var/lib/wpatrol"

// UserMode reports whether wpatrol runs as an ordinary user, on servers
// where root is not available: the configuration and the state are then in
// the user's home, and the sites searched are the user's. Replaced in tests.
var UserMode = func() bool { return os.Geteuid() != 0 }

// home returns the user's home directory ("" if unknown).
func home() string {
	h, _ := os.UserHomeDir()
	return h
}

// ConfigPath is the default configuration file: DefaultPath as root,
// ~/.config/wpatrol/config.yaml as a user.
func ConfigPath() string {
	if UserMode() {
		return filepath.Join(home(), ".config", "wpatrol", "config.yaml")
	}
	return DefaultPath
}

// StateDir is the default state directory: DefaultStateDir as root,
// ~/.local/state/wpatrol as a user.
func StateDir() string {
	if UserMode() {
		return filepath.Join(home(), ".local", "state", "wpatrol")
	}
	return DefaultStateDir
}

// DefaultRoots are the directories searched when none is configured: nil
// (the discovery defaults) as root, the home directory as a user, whose
// files are the only ones it can read.
func DefaultRoots() []string {
	if UserMode() {
		return []string{home()}
	}
	return nil
}

// Config is the content of the configuration file.
type Config struct {
	// ServerName identifies this server in notifications (default: hostname).
	ServerName string `yaml:"server_name"`
	// Level decides what scans show and notify, from 1 (signs of an attack
	// only) to 5 or "max" (everything); default 3.
	Level     string    `yaml:"level"`
	StateDir  string    `yaml:"state_dir"`
	Discovery Discovery `yaml:"discovery"`
	Notify    Notify    `yaml:"notify"`
	// Ignore lists glob patterns of paths whose findings are not reported.
	Ignore []string `yaml:"ignore"`
	// Vulnerabilities configures the check of known vulnerabilities.
	Vulnerabilities Vulnerabilities `yaml:"vulnerabilities"`
	// HTTP configures the checks made through the web server.
	HTTP HTTP `yaml:"http"`
	// MalwareRules adds YARA rules to the malware signatures.
	MalwareRules MalwareRules `yaml:"malware_rules"`
	// Events configures the log of scans and problems, for Wazuh and
	// other collectors.
	Events Events `yaml:"events"`
	// Reports configures the copy of every scan kept for wpatrol report.
	Reports Reports `yaml:"reports"`
	// Skip lists checks not run on some sites.
	Skip []Skip `yaml:"skip"`
	// Heartbeat tells an external monitor that the scheduled scans run.
	Heartbeat *Heartbeat `yaml:"heartbeat"`
	// Update configures the automatic installation of new releases.
	Update Update `yaml:"update"`

	// Path is the file the configuration was read from ("" when none exists).
	Path string `yaml:"-"`
	// Warnings are non-fatal problems, e.g. a file readable by other users.
	Warnings []string `yaml:"-"`
}

// Discovery mirrors the --root, --exclude and --max-depth flags.
type Discovery struct {
	Roots    []string `yaml:"roots"`
	Exclude  []string `yaml:"exclude"`
	MaxDepth int      `yaml:"max_depth"`
}

// Vulnerabilities configures the known-vulnerabilities check, which uses
// the Wordfence Intelligence feed (a free API key is needed).
type Vulnerabilities struct {
	WordfenceAPIKey string `yaml:"wordfence_api_key"`
}

// HTTP configures the checks that ask the web server what it really serves.
type HTTP struct {
	// Enabled turns them on (default: off).
	Enabled bool `yaml:"enabled"`
	// ConnectTo sends the requests to this address (for example 127.0.0.1)
	// instead of the one in DNS, keeping the name of the site.
	ConnectTo string `yaml:"connect_to"`
	// Probes adds xmlrpc.php and the enumeration of users (REST API,
	// ?author=1), which fail2ban and firewall plugins take for an attack
	// (default: off).
	Probes bool `yaml:"probes"`
}

// MalwareRules adds external YARA rules to the signatures of
// content-malware. wpatrol ships none: the rule files are chosen, and kept
// up to date, by the administrator.
type MalwareRules struct {
	// Paths are rule files or directories of .yar and .yara files
	// (default: none, rules off).
	Paths []string `yaml:"paths"`
	// Disable lists rule names, or patterns such as SUSP_*, never
	// reported: rules that flag legitimate code.
	Disable []string `yaml:"disable"`
}

// Enabled reports whether rules are configured.
func (m MalwareRules) Enabled() bool { return len(m.Paths) > 0 }

// Skip excludes a check on some sites, by name (as `wpatrol sites` shows
// it) or by path (web root, project root or a directory above them).
type Skip struct {
	Check  string   `yaml:"check"`
	Sites  []string `yaml:"sites"`
	Reason string   `yaml:"reason"`
}

// CheckIDs are the checks that can be excluded (the IDs of every check).
var CheckIDs = []string{
	"core-integrity", "uploads-php", "content-malware", "plugin-integrity", "outdated", "sensitive-files",
	"permissions", "hardening", "admin-users", "database", "db-health", "vulnerabilities", "http",
}

// Update says which new releases the daily update job installs by itself
// (wpatrol self-update --auto, installed by wpatrol schedule install).
type Update struct {
	// Auto is off (default), patch, minor or all.
	Auto string `yaml:"auto"`
	// Delay is how long a release must have been published before it is
	// installed: 0, 12h, 2d (default 2d).
	Delay string `yaml:"delay"`
}

// UpdatePolicy returns the parsed update.auto.
func (c *Config) UpdatePolicy() update.Policy {
	p, _ := update.ParsePolicy(c.Update.Auto)
	return p
}

// UpdateDelay returns the parsed update.delay.
func (c *Config) UpdateDelay() time.Duration {
	d, _ := update.ParseDelay(c.Update.Delay)
	return d
}

// Heartbeat is requested after every scan with --notify (the scheduled
// ones), so that a monitor raises an alert when it stops arriving.
type Heartbeat struct {
	// URL is requested after every scan that did its job.
	URL string `yaml:"url"`
	// FailURL is requested when the scan or the notifications failed.
	FailURL string `yaml:"fail_url"`
}

// Events writes a JSON event for every scan and for every problem that
// appears or goes away.
type Events struct {
	// File is the events file, one JSON object per line ("" = none).
	File string `yaml:"file"`
	// Syslog also sends the events to the local syslog (journald).
	Syslog bool `yaml:"syslog"`
}

// Reports configures the full results of the scans kept on disk, read
// back with wpatrol report.
type Reports struct {
	// Dir is where they are kept (default DefaultReportsDir).
	Dir string `yaml:"dir"`
	// MaxAge is how long they are kept, such as 90d or 720h (default
	// DefaultReportsMaxAge); 0 saves none.
	MaxAge string `yaml:"max_age"`
	// MaxAgeDefault tells whether MaxAge is the default, not set in the
	// file (for config check).
	MaxAgeDefault bool `yaml:"-"`
}

// DefaultReportsMaxAge is how long reports are kept by default.
const DefaultReportsMaxAge = "90d"

// maxReportsAge bounds reports.max_age: ten years.
const maxReportsAge = 3650 * 24 * time.Hour

// ParseAge parses a retention such as 90d, 720h or 0.
func ParseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var d time.Duration
	var err error
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		days, err = strconv.Atoi(n)
		d = time.Duration(days) * 24 * time.Hour
	} else if s == "0" {
		d = 0
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d < 0 || d > maxReportsAge {
		return 0, fmt.Errorf("%q is not a duration such as 90d, 720h or 0 (at most 3650d)", s)
	}
	return d, nil
}

// ReportsMaxAge returns the parsed reports.max_age (0: no reports).
func (c *Config) ReportsMaxAge() time.Duration {
	d, _ := ParseAge(c.Reports.MaxAge)
	return d
}

// DefaultReportsDir is where reports are kept: /var/log/wpatrol/reports as
// root, the state directory as a user.
func DefaultReportsDir() string {
	if UserMode() {
		return filepath.Join(StateDir(), "reports")
	}
	return "/var/log/wpatrol/reports"
}

// Enabled reports whether events are written anywhere.
func (e Events) Enabled() bool { return e.File != "" || e.Syslog }

// DefaultEventsFile is the suggested events file: /var/log/wpatrol as
// root, the state directory as a user.
func DefaultEventsFile() string {
	if UserMode() {
		return filepath.Join(StateDir(), "events.json")
	}
	return "/var/log/wpatrol/events.json"
}

// Notify configures notifications.
type Notify struct {
	// MinSeverity is the lowest severity that is notified, on top of the
	// level (default: info, that is everything the level shows).
	MinSeverity string `yaml:"min_severity"`
	// ReportUnchecked notifies checks that could not run (default: true).
	ReportUnchecked *bool `yaml:"report_unchecked"`
	// UpdateCheck notifies once when a newer wpatrol release exists (default: true).
	UpdateCheck *bool `yaml:"update_check"`
	// Summary sends a status report per server: weekly (default), daily or off.
	Summary string `yaml:"summary"`
	// SummaryDay is the weekday of the weekly summary (default: monday).
	SummaryDay string    `yaml:"summary_day"`
	Discord    *Discord  `yaml:"discord"`
	Slack      *Slack    `yaml:"slack"`
	Telegram   *Telegram `yaml:"telegram"`
	Email      *Email    `yaml:"email"`
	SES        *SES      `yaml:"ses"`
}

// SES sends notifications through the Amazon SES API. Without access keys
// the standard AWS credential chain is used (on EC2: the instance role).
type SES struct {
	Region          string   `yaml:"region"`
	From            string   `yaml:"from"`
	To              []string `yaml:"to"`
	AccessKeyID     string   `yaml:"access_key_id"`
	SecretAccessKey string   `yaml:"secret_access_key"`
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{30,}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]+|@[A-Za-z][A-Za-z0-9_]{3,})$`)
)

// Discord sends notifications to a Discord channel through a webhook.
type Discord struct {
	WebhookURL string `yaml:"webhook_url"`
}

// Slack sends notifications to a Slack channel through an incoming webhook.
type Slack struct {
	WebhookURL string `yaml:"webhook_url"`
}

// Telegram sends notifications to a chat through a bot.
type Telegram struct {
	// BotToken is the token given by @BotFather.
	BotToken string `yaml:"bot_token"`
	// ChatID is the chat: a number (negative for groups and channels) or
	// @name for a public channel.
	ChatID string `yaml:"chat_id"`
	// ThreadID is the topic in a group with topics (optional).
	ThreadID int `yaml:"thread_id"`
}

// Email sends notifications through an SMTP server.
type Email struct {
	Host     string   `yaml:"host"`
	Port     int      `yaml:"port"`
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
	// Security is "starttls" (default), "tls" (implicit, usually port 465) or
	// "none" (only for a local relay).
	Security string `yaml:"security"`
}

// Load reads the configuration. With an empty path it reads ConfigPath() and
// falls back to defaults when that file does not exist; an explicit path
// must exist.
func Load(path string) (*Config, error) {
	explicit := path != ""
	if !explicit {
		path = ConfigPath()
	}
	cfg := &Config{}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // a typo in a key is an error, not a silently ignored setting
		// io.EOF means an empty file: defaults only.
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		cfg.Path = path
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 && cfg.hasSecrets() {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
				"%s contains secrets and is readable by other users: run chmod 600 %s", path, path))
		}
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		// No configuration file: defaults only.
	default:
		return nil, err
	}

	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		if cfg.Path != "" {
			return nil, fmt.Errorf("%s: %w", cfg.Path, err)
		}
		return nil, err
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.ServerName == "" {
		if h, err := os.Hostname(); err == nil {
			c.ServerName = h
		}
	}
	if c.StateDir == "" {
		c.StateDir = StateDir()
	}
	if c.Reports.Dir == "" {
		c.Reports.Dir = DefaultReportsDir()
	}
	if strings.TrimSpace(c.Reports.MaxAge) == "" {
		c.Reports.MaxAge = DefaultReportsMaxAge
		c.Reports.MaxAgeDefault = true
	}
	if len(c.Discovery.Roots) == 0 {
		c.Discovery.Roots = DefaultRoots()
	}
	if c.Level == "" {
		c.Level = strconv.Itoa(findings.DefaultLevel)
	}
	if c.Notify.MinSeverity == "" {
		c.Notify.MinSeverity = "info"
	}
	if c.Notify.ReportUnchecked == nil {
		yes := true
		c.Notify.ReportUnchecked = &yes
	}
	if c.Notify.UpdateCheck == nil {
		yes := true
		c.Notify.UpdateCheck = &yes
	}
	if c.Notify.Summary == "" {
		c.Notify.Summary = "weekly"
	}
	if c.Notify.SummaryDay == "" {
		c.Notify.SummaryDay = "monday"
	}
	c.Notify.Summary = strings.ToLower(c.Notify.Summary)
	c.Notify.SummaryDay = strings.ToLower(c.Notify.SummaryDay)
	if e := c.Notify.Email; e != nil {
		if e.Security == "" {
			e.Security = "starttls"
		}
		if e.Port == 0 {
			if e.Security == "tls" {
				e.Port = 465
			} else {
				e.Port = 587
			}
		}
	}
}

func (c *Config) validate() error {
	switch c.Notify.Summary {
	case "weekly", "daily", "off":
	default:
		return fmt.Errorf("notify.summary: %q is not one of weekly, daily, off", c.Notify.Summary)
	}
	if _, ok := weekdays[c.Notify.SummaryDay]; !ok {
		return fmt.Errorf("notify.summary_day: %q is not a weekday (monday ... sunday)", c.Notify.SummaryDay)
	}
	for _, p := range c.Ignore {
		if strings.TrimSpace(p) == "" || !doublestar.ValidatePattern(p) {
			return fmt.Errorf("ignore: invalid pattern %q", p)
		}
	}
	if _, err := findings.ParseLevel(c.Level); err != nil {
		return fmt.Errorf("level: %w", err)
	}
	if _, err := findings.ParseSeverity(c.Notify.MinSeverity); err != nil {
		return fmt.Errorf("notify.min_severity: %w", err)
	}
	if t := c.HTTP.ConnectTo; t != "" && (strings.ContainsAny(t, " /") || strings.Count(t, ":") == 1) {
		return fmt.Errorf("http.connect_to: %q must be an address or a host name, without port", t)
	}
	for i, sk := range c.Skip {
		known := false
		for _, id := range CheckIDs {
			known = known || id == sk.Check
		}
		switch {
		case !known:
			return fmt.Errorf("skip[%d].check: %q is not a check (one of: %s)", i, sk.Check, strings.Join(CheckIDs, ", "))
		case len(sk.Sites) == 0:
			return fmt.Errorf("skip[%d]: no sites for %s", i, sk.Check)
		}
		for _, site := range sk.Sites {
			if strings.TrimSpace(site) == "" {
				return fmt.Errorf("skip[%d].sites: empty site name", i)
			}
		}
	}
	for _, p := range c.MalwareRules.Paths {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("malware_rules.paths: %q must be an absolute path", p)
		}
	}
	for _, d := range c.MalwareRules.Disable {
		if _, err := path.Match(d, ""); err != nil || strings.TrimSpace(d) == "" {
			return fmt.Errorf("malware_rules.disable: invalid pattern %q", d)
		}
	}
	if f := c.Events.File; f != "" && !filepath.IsAbs(f) {
		return fmt.Errorf("events.file: %q must be an absolute path", f)
	}
	if !filepath.IsAbs(c.Reports.Dir) {
		return fmt.Errorf("reports.dir: %q must be an absolute path", c.Reports.Dir)
	}
	if _, err := ParseAge(c.Reports.MaxAge); err != nil {
		return fmt.Errorf("reports.max_age: %w", err)
	}
	if d := c.Notify.Discord; d != nil {
		u, err := url.Parse(d.WebhookURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("notify.discord.webhook_url must be an https:// URL")
		}
	}
	if _, err := update.ParsePolicy(c.Update.Auto); err != nil {
		return fmt.Errorf("update.auto: %w", err)
	}
	if _, err := update.ParseDelay(c.Update.Delay); err != nil {
		return fmt.Errorf("update.delay: %w", err)
	}
	if h := c.Heartbeat; h != nil {
		for _, f := range []struct{ name, value string }{{"url", h.URL}, {"fail_url", h.FailURL}} {
			if f.value == "" && f.name == "fail_url" {
				continue
			}
			u, err := url.Parse(f.value)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("heartbeat.%s must be an https:// or http:// URL", f.name)
			}
		}
	}
	if tg := c.Notify.Telegram; tg != nil {
		if !telegramToken.MatchString(tg.BotToken) {
			return errors.New("notify.telegram.bot_token must be the token given by @BotFather (123456:ABC...)")
		}
		if !telegramChat.MatchString(tg.ChatID) {
			return errors.New("notify.telegram.chat_id must be the number of the chat (e.g. -1001234567890) or @channelname")
		}
		if tg.ThreadID < 0 {
			return errors.New("notify.telegram.thread_id must be the number of a topic")
		}
	}
	if sl := c.Notify.Slack; sl != nil {
		u, err := url.Parse(sl.WebhookURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("notify.slack.webhook_url must be an https:// URL")
		}
	}
	if e := c.Notify.Email; e != nil {
		var missing []string
		if e.Host == "" {
			missing = append(missing, "host")
		}
		if e.From == "" {
			missing = append(missing, "from")
		}
		if len(e.To) == 0 {
			missing = append(missing, "to")
		}
		if len(missing) > 0 {
			return fmt.Errorf("notify.email: missing %s", strings.Join(missing, ", "))
		}
		switch e.Security {
		case "starttls", "tls", "none":
		default:
			return fmt.Errorf("notify.email.security: %q is not one of starttls, tls, none", e.Security)
		}
		if e.Security == "none" && e.Password != "" {
			return errors.New("notify.email: refusing to send a password without encryption (security: none)")
		}
	}
	if s := c.Notify.SES; s != nil {
		var missing []string
		if s.Region == "" {
			missing = append(missing, "region")
		}
		if s.From == "" {
			missing = append(missing, "from")
		}
		if len(s.To) == 0 {
			missing = append(missing, "to")
		}
		if len(missing) > 0 {
			return fmt.Errorf("notify.ses: missing %s", strings.Join(missing, ", "))
		}
		if (s.AccessKeyID == "") != (s.SecretAccessKey == "") {
			return errors.New("notify.ses: set both access_key_id and secret_access_key, or neither to use the instance role")
		}
	}
	return nil
}

func (c *Config) hasSecrets() bool {
	return c.Notify.Discord != nil || c.Notify.Slack != nil || c.Notify.Telegram != nil || c.Heartbeat != nil || c.Vulnerabilities.WordfenceAPIKey != "" ||
		(c.Notify.Email != nil && c.Notify.Email.Password != "") ||
		(c.Notify.SES != nil && c.Notify.SES.SecretAccessKey != "")
}

var weekdays = map[string]time.Weekday{
	"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday, "wednesday": time.Wednesday,
	"thursday": time.Thursday, "friday": time.Friday, "saturday": time.Saturday,
}

// SummaryWeekday returns the parsed notify.summary_day.
func (c *Config) SummaryWeekday() time.Weekday { return weekdays[c.Notify.SummaryDay] }

// LevelNumber returns the parsed level.
func (c *Config) LevelNumber() int {
	n, err := findings.ParseLevel(c.Level)
	if err != nil {
		return findings.DefaultLevel
	}
	return n
}

// MinSeverity returns the parsed notify.min_severity.
func (c *Config) MinSeverity() findings.Severity {
	s, _ := findings.ParseSeverity(c.Notify.MinSeverity)
	return s
}

// Channels lists the configured notification channels.
func (c *Config) Channels() []string {
	var out []string
	if c.Notify.Discord != nil {
		out = append(out, "discord")
	}
	if c.Notify.Slack != nil {
		out = append(out, "slack")
	}
	if c.Notify.Telegram != nil {
		out = append(out, "telegram")
	}
	if c.Notify.Email != nil {
		out = append(out, "email")
	}
	if c.Notify.SES != nil {
		out = append(out, "ses")
	}
	return out
}

// Example returns a commented configuration file, printed by `wpatrol
// config example`, with the paths of the current mode (root or user).
func Example() string {
	roots := "[/home, /var/www, /srv]"
	if r := DefaultRoots(); r != nil {
		roots = "[" + strings.Join(r, ", ") + "]"
	}
	return `# wpatrol configuration (` + ConfigPath() + `).
# It contains secrets: keep it readable only by its owner (chmod 600).

# Name of this server in notifications (default: the hostname).
# server_name: web-01

# Where wpatrol remembers which problems were already notified.
# state_dir: ` + StateDir() + `

discovery:
  # Directories searched for WordPress installations.
  roots: ` + roots + `
  # Path prefixes to skip.
  exclude: []
  # max_depth: 8

# Paths whose findings are not reported: files you have checked and know to
# be legitimate. Glob patterns; without a leading "/" they match at any depth.
# ignore:
#   - wp-content/uploads/my-plugin-cache/**
#   - /home/acme/webapps/shop/wp-content/uploads/legacy/tool.php

# What scans show and notify, like the levels of PHPStan: each level adds
# to the one before.
#   1  signs of an attack (malware, modified files, new administrators…)
#   2  + less certain signs, and what attackers can use now at high
#      severity (known vulnerabilities, downloadable dumps…)
#   3  + the rest of what attackers can use now (default)
#   4  + hygiene (PHP out of support, abandoned plugins…) and low findings
#      of the levels before
#   5  everything, "max" too (missing 2FA, DISALLOW_FILE_EDIT, database
#      maintenance…)
# Checks that could not run are always shown. wpatrol scan --level N
# overrides it for one scan.
level: 3

notify:
  # Lowest severity notified, on top of the level: info (default, all that
  # the level shows), low, medium, high, critical.
  # min_severity: info
  # Also notify checks that could not run (for example a network error).
  report_unchecked: true
  # Notify once when a newer wpatrol release is available.
  update_check: true
  # Status report of this server (wpatrol version, sites, open problems),
  # sent by the first scheduled scan of the period: weekly, daily or off.
  # If it stops arriving, wpatrol is not running on this server.
  summary: weekly
  summary_day: monday

  # discord:
  #   webhook_url: https://discord.com/api/webhooks/...

  # Slack incoming webhook of a Slack app, for one channel.
  # slack:
  #   webhook_url: https://hooks.slack.com/services/...

  # Telegram bot (create it with @BotFather) and the chat it writes to: a
  # private chat, a group or a channel where the bot is an administrator.
  # telegram:
  #   bot_token: "123456789:AA..."
  #   chat_id: "-1001234567890"   # or "@channelname" for a public channel
  #   # thread_id: 42             # topic, in a group with topics

  # email:
  #   host: smtp.example.com
  #   port: 587
  #   security: starttls      # starttls, tls (port 465) or none (local relay only)
  #   username: wpatrol@example.com
  #   password: secret
  #   from: wpatrol@example.com
  #   to: [you@example.com]

  # Amazon SES (API, no SMTP). The sender must be a verified identity.
  # Without access keys the AWS credential chain is used: on EC2 attach an
  # instance role allowed to call ses:SendEmail and no secret is stored here.
  # ses:
  #   region: eu-south-1
  #   from: wpatrol@example.com
  #   to: [you@example.com]
  #   access_key_id: AKIA...
  #   secret_access_key: ...

# Known vulnerabilities of the core, plugins and themes installed, from the
# Wordfence Intelligence feed. The API key is free: create an account on
# wordfence.com and generate it in the Wordfence Intelligence section.
# Without a key this check does not run.
# vulnerabilities:
#   wordfence_api_key: ...

# Checks not run on some sites, for known reasons (a database reachable
# only from containers, credentials in the environment of PHP-FPM). Sites
# by name, as ` + "`wpatrol sites`" + ` shows them, or by path. Scans list them
# as excluded.
# skip:
#   - check: admin-users
#     sites: [docker-site, /home/acme/webapps/legacy]
#     reason: database reachable only from the containers

# YARA rules added to the malware signatures of themes and plugins
# (content-malware). wpatrol ships none: choose the rule files, check their
# license and keep them up to date yourself. Generic rules ("suspicious",
# obfuscation) flag many legitimate plugins: disable them by name.
# Rules that use what wpatrol does not support (modules such as pe, for
# loops, the xor and base64 modifiers) are skipped: wpatrol config check
# lists them. Run as root, wpatrol only accepts rules in files and
# directories that root owns and that nobody else can write to.
# malware_rules:
#   paths: [/etc/wpatrol/rules]
#   disable: [SUSP_*, ObfuscatedPhp]

# Log of the scans and of the problems that appear or go away, one JSON
# object per line: for Wazuh (localfile with log_format json) and other
# collectors. Every severity is written, not only the notified ones. The
# file is rotated at 10 MB (3 old copies are kept).
# events:
#   file: ` + DefaultEventsFile() + `
#   # Also send the events to syslog/journald (tag wpatrol).
#   syslog: false

# The full results of every scan, read with wpatrol report, kept for
# max_age (such as 90d or 720h; 0 saves none).
# reports:
#   dir: ` + DefaultReportsDir() + `
#   max_age: ` + DefaultReportsMaxAge + `

# Automatic updates: the daily update job (installed by wpatrol schedule
# install) installs new signed releases by itself. The new binary is tried
# with this configuration before it replaces the old one, and every update
# (or failure) is notified. auto: off (default); patch: fixes only, e.g.
# 0.12.2 -> 0.12.3; minor: also 0.12 -> 0.13 (before 1.0 these may change
# the configuration); all: also major versions. Releases are installed only
# once they have been published for delay (default 2d; 0 = at the first run
# after the release). Releases not covered are notified, as with
# update_check.
# update:
#   auto: patch
#   delay: 2d

# Dead man's switch: after every scheduled scan, request a URL of a
# monitor, which raises an alert when it stops hearing from this server
# (server down, timer broken, wpatrol failing). Findings on the sites are
# not a failure; a failed scan or failed notifications are. In the URLs,
# {status} becomes up or down, {message} a short description of the scan
# and {duration_ms} its duration. Without fail_url a failure is sent to url
# only if it holds {status}; otherwise nothing is sent and the monitor
# notices the missing heartbeat.
# heartbeat:
#   # Uptime Kuma, Push monitor:
#   url: https://kuma.example.com/api/push/TOKEN?status={status}&msg={message}&ping={duration_ms}
#   # healthchecks.io: url https://hc-ping.com/UUID, fail_url .../fail.
#   # Better Stack: url .../api/v1/heartbeat/TOKEN, fail_url .../fail.

# Ask the web server what it really serves: whether the dumps, backups and
# logs found are downloadable (their severity is raised, or lowered when the
# server denies them), PHP in uploads, directory listing. A few GET requests
# per site, to the address of the site (home). Off by default.
# The requests come from this server: for the sites it hosts, from its own
# public address. Add that address to ignoreip in fail2ban (and to the
# allowed addresses of firewall plugins), or use connect_to: 127.0.0.1.
# http:
#   enabled: true
#   # Send the requests to this server instead of the address in DNS
#   # (for example to skip a CDN); the site name is kept for TLS.
#   # connect_to: 127.0.0.1
#   # Also check XML-RPC and whether user names can be listed (REST API,
#   # ?author=1). fail2ban filters and firewall plugins take these
#   # requests for an attack and can ban this server's address.
#   # probes: false
`
}

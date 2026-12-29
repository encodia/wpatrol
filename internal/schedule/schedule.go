// Package schedule installs the periodic scan: a systemd timer where
// systemd is available, a cron entry otherwise.
package schedule

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // validate time zones even where the system lacks zoneinfo
)

// DefaultTimes are the daily scan times.
var DefaultTimes = []string{"05:00", "14:00"}

const (
	serviceFile = "/etc/systemd/system/wpatrol.service"
	timerFile   = "/etc/systemd/system/wpatrol.timer"
	cronFile    = "/etc/cron.d/wpatrol"
)

// Options describes the schedule to install.
type Options struct {
	// Times are daily times in 24-hour HH:MM format.
	Times []string
	// Timezone is an IANA name such as "Europe/Rome"; empty means the
	// server's time zone.
	Timezone string
	// Binary is the absolute path of the wpatrol executable.
	Binary string
	// Root prefixes every path (tests only).
	Root string
	// Output is the file that receives the output of each run (user
	// crontab only; "" discards it).
	Output string
	// FeedMinute is the minute of the hourly feed refresh (see FeedMinute).
	FeedMinute int
	// UpdateHour and UpdateMinute are the time of the daily update job
	// (see UpdateTime).
	UpdateHour, UpdateMinute int
	// Writable are other directories the scan writes to, besides
	// /var/lib/wpatrol and /var/log/wpatrol: a state directory, events
	// file or reports directory configured elsewhere. They must exist.
	Writable []string
}

// Runner runs a system command (systemctl); replaced in tests.
type Runner func(name string, args ...string) error

var reTime = regexp.MustCompile(`^([01]?\d|2[0-3]):([0-5]\d)$`)

// Validate checks the options and normalises the times to HH:MM.
func (o *Options) Validate() error {
	if len(o.Times) == 0 {
		return errors.New("at least one time is required")
	}
	seen := map[string]bool{}
	for i, t := range o.Times {
		m := reTime.FindStringSubmatch(strings.TrimSpace(t))
		if m == nil {
			return fmt.Errorf("invalid time %q: use HH:MM, e.g. 05:00", t)
		}
		h, _ := strconv.Atoi(m[1])
		o.Times[i] = fmt.Sprintf("%02d:%s", h, m[2])
		if seen[o.Times[i]] {
			return fmt.Errorf("time %s is repeated", o.Times[i])
		}
		seen[o.Times[i]] = true
	}
	if o.Timezone != "" {
		if _, err := time.LoadLocation(o.Timezone); err != nil {
			return fmt.Errorf("unknown time zone %q (use an IANA name such as Europe/Rome)", o.Timezone)
		}
	}
	if !filepath.IsAbs(o.Binary) {
		return fmt.Errorf("binary path must be absolute: %q", o.Binary)
	}
	return nil
}

// ServiceUnit is the systemd service that runs one scan.
func ServiceUnit(o Options) string {
	return `# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=wpatrol: WordPress security scan
Documentation=https://github.com/encodia/wpatrol
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + o.Binary + ` scan --notify --color never
# Exit code 1 means "findings reported": the scan itself succeeded.
# Exit code 2 (checks not run, notifications failed) marks the unit failed.
SuccessExitStatus=1
TimeoutStartSec=2h

# Stay out of the way of the web sites: lowest CPU and I/O priority.
Nice=19
CPUSchedulingPolicy=batch
IOSchedulingClass=idle
CPUQuota=50%
# The kernel charges to the service the cache of the files it reads
# (contents, inodes, directory entries), far more than wpatrol's own memory
# when hundreds of thousands of files are walked. Above MemoryHigh that
# cache is reclaimed while the scan goes on; MemoryMax is only a safety net,
# so that the cache is never short of room when it cannot be reclaimed.
MemoryHigh=384M
MemoryMax=1G

# Where wpatrol remembers what was already notified (/var/lib/wpatrol),
# and where it keeps events and reports (/var/log/wpatrol).
StateDirectory=wpatrol
StateDirectoryMode=0700
LogsDirectory=wpatrol
LogsDirectoryMode=0700
UMask=0077
` + writablePaths(o.Writable) + `
` + hardening
}

// hardening restricts the services to reading files and reaching the
// network.
const hardening = `# Hardening: wpatrol only needs to read files and reach the network.
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
PrivateDevices=true
NoNewPrivileges=true
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
`

// TimerUnit is the systemd timer that starts the service.
func TimerUnit(o Options) string {
	var b strings.Builder
	b.WriteString(`# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=Run wpatrol daily at ` + strings.Join(o.Times, ", ") + zoneLabel(o.Timezone) + `

[Timer]
`)
	for _, t := range o.Times {
		b.WriteString("OnCalendar=*-*-* " + t + ":00")
		if o.Timezone != "" {
			b.WriteString(" " + o.Timezone)
		}
		b.WriteString("\n")
	}
	b.WriteString(`# Run at boot if the server was off at the scheduled time.
Persistent=true
AccuracySec=1min

[Install]
WantedBy=timers.target
`)
	return b.String()
}

// CronEntry is the /etc/cron.d file used where systemd is not available.
func CronEntry(o Options, logger string) string {
	slots, gate := cronSlots(o)
	var b strings.Builder
	b.WriteString("# Installed by \"wpatrol schedule install\". Changes are overwritten on reinstall.\n")
	fmt.Fprintf(&b, "# Daily scan at %s%s.\n", strings.Join(o.Times, ", "), zoneLabel(o.Timezone))
	b.WriteString("SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
	sink := ">/dev/null 2>&1"
	if logger != "" {
		sink = "2>&1 | " + logger + " -t wpatrol"
	}
	for _, s := range slots {
		fmt.Fprintf(&b, "%d %d * * * root nice -n 19 %s %s\n", s.minute, s.hour, scanCommand(o, gate), sink)
	}
	b.WriteString("# Vulnerability feed, refreshed hourly at this server's minute (downloads at most once a day).\n")
	fmt.Fprintf(&b, "%d * * * * root nice -n 19 %s %s %s\n", o.FeedMinute, o.Binary, FeedCommand, sink)
	b.WriteString("# New releases allowed by update.auto, daily at this server's time (nothing happens while it is off).\n")
	fmt.Fprintf(&b, "%d %d * * * root nice -n 19 %s %s %s\n", o.UpdateMinute, o.UpdateHour, o.Binary, UpdateCommand, sink)
	return b.String()
}

func zoneLabel(tz string) string {
	if tz == "" {
		return " (server time)"
	}
	return " (" + tz + ")"
}

// HasSystemd reports whether systemd is the running init system.
func HasSystemd(root string) bool {
	info, err := os.Stat(filepath.Join(root, "/run/systemd/system"))
	return err == nil && info.IsDir()
}

// Result describes what Install did.
type Result struct {
	Backend string   // "systemd" or "cron"
	Files   []string // files written
}

// Install writes the schedule and activates it.
func Install(o Options, run Runner) (Result, error) {
	if err := o.Validate(); err != nil {
		return Result{}, err
	}
	if HasSystemd(o.Root) {
		files := map[string]string{serviceFile: ServiceUnit(o), timerFile: TimerUnit(o),
			feedServiceFile: FeedServiceUnit(o), feedTimerFile: FeedTimerUnit(o),
			updateServiceFile: UpdateServiceUnit(o), updateTimerFile: UpdateTimerUnit(o)}
		res := Result{Backend: "systemd"}
		for _, p := range []string{serviceFile, timerFile, feedServiceFile, feedTimerFile, updateServiceFile, updateTimerFile} {
			full := filepath.Join(o.Root, p)
			if err := writeFile(full, files[p], 0o644); err != nil {
				return res, err
			}
			res.Files = append(res.Files, full)
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return res, err
		}
		// Remove a cron entry left by an earlier install without systemd.
		os.Remove(filepath.Join(o.Root, cronFile))
		return res, run("systemctl", "enable", "--now", "wpatrol.timer", feedTimer, updateTimer)
	}

	dir := filepath.Join(o.Root, filepath.Dir(cronFile))
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return Result{}, errors.New("neither systemd nor /etc/cron.d is available: schedule `wpatrol scan --notify` with your own scheduler")
	}
	full := filepath.Join(o.Root, cronFile)
	if err := writeFile(full, CronEntry(o, findLogger(o.Root)), 0o644); err != nil {
		return Result{}, err
	}
	return Result{Backend: "cron", Files: []string{full}}, nil
}

// dropInDirs hold overrides made with `systemctl edit` (for example a
// higher MemoryMax): they belong to the units and go with them.
var dropInDirs = []string{serviceFile + ".d", timerFile + ".d", feedServiceFile + ".d", feedTimerFile + ".d",
	updateServiceFile + ".d", updateTimerFile + ".d"}

// Remove deactivates and deletes the schedule; it returns the files removed.
func Remove(root string, run Runner) ([]string, error) {
	var removed []string
	systemd := HasSystemd(root)
	if systemd {
		if _, err := os.Stat(filepath.Join(root, timerFile)); err == nil {
			// Errors are ignored: the timer may already be disabled, and no
			// scan may be running.
			run("systemctl", "disable", "--now", "wpatrol.timer")
			run("systemctl", "stop", "wpatrol.service")
		}
		if _, err := os.Stat(filepath.Join(root, feedTimerFile)); err == nil {
			run("systemctl", "disable", "--now", feedTimer)
			run("systemctl", "stop", "wpatrol-feed.service")
		}
		if _, err := os.Stat(filepath.Join(root, updateTimerFile)); err == nil {
			run("systemctl", "disable", "--now", updateTimer)
			run("systemctl", "stop", "wpatrol-update.service")
		}
	}
	for _, p := range []string{timerFile, serviceFile, feedTimerFile, feedServiceFile, updateTimerFile, updateServiceFile, cronFile} {
		full := filepath.Join(root, p)
		err := os.Remove(full)
		switch {
		case err == nil:
			removed = append(removed, full)
		case !errors.Is(err, os.ErrNotExist):
			return removed, err
		}
	}
	for _, d := range dropInDirs {
		full := filepath.Join(root, d)
		if _, err := os.Stat(full); err != nil {
			continue
		}
		if err := os.RemoveAll(full); err != nil {
			return removed, err
		}
		removed = append(removed, full)
	}
	if systemd && len(removed) > 0 {
		if err := run("systemctl", "daemon-reload"); err != nil {
			return removed, err
		}
		// Forget a failed last run, which monitoring (node_exporter's systemd
		// collector, for one) would otherwise keep reporting.
		run("systemctl", "reset-failed", "wpatrol.service", "wpatrol.timer", "wpatrol-feed.service", feedTimer,
			"wpatrol-update.service", updateTimer)
	}
	return removed, nil
}

// Installed returns the schedule files present.
func Installed(root string) []string {
	var out []string
	for _, p := range []string{serviceFile, timerFile, feedServiceFile, feedTimerFile, updateServiceFile, updateTimerFile, cronFile} {
		full := filepath.Join(root, p)
		if _, err := os.Stat(full); err == nil {
			out = append(out, full)
		}
	}
	return out
}

func findLogger(root string) string {
	for _, p := range []string{"/usr/bin/logger", "/bin/logger"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			return p
		}
	}
	return ""
}

func writeFile(path, content string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writablePaths lets the scan write to directories configured outside
// /var/lib/wpatrol and /var/log/wpatrol, which ProtectSystem=strict keeps
// read-only.
func writablePaths(dirs []string) string {
	if len(dirs) == 0 {
		return ""
	}
	return "# Directories set in the configuration.\nReadWritePaths=" + strings.Join(dirs, " ") + "\n"
}

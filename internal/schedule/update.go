package schedule

import (
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
)

// The update job runs `wpatrol self-update --auto` once a day. It does
// nothing unless update.auto is set in the configuration, so it is always
// installed: turning automatic updates on or off is a change of the
// configuration only.
//
// It is a service of its own, not part of the scan: the scan cannot write
// the binary (ProtectSystem=strict), so a scan influenced by a compromised
// site cannot replace it, and a release whose scans fail can still be
// replaced by the next one.
const (
	updateServiceFile = "/etc/systemd/system/wpatrol-update.service"
	updateTimerFile   = "/etc/systemd/system/wpatrol-update.timer"
	updateTimer       = "wpatrol-update.timer"
	// UpdateCommand is what the job runs.
	UpdateCommand = "self-update --auto --color never"
)

// UpdateTime is the hour and minute of the daily update job on this
// machine: between 03:00 and 04:59 server time, derived from the machine
// ID like FeedMinute, so that servers do not update at the same minute.
func UpdateTime(root string) (hour, minute int) {
	id, err := os.ReadFile(filepath.Join(root, "/etc/machine-id"))
	if err != nil || len(strings.TrimSpace(string(id))) == 0 {
		h, _ := os.Hostname()
		id = []byte(h)
	}
	f := fnv.New32a()
	f.Write([]byte("update\x00" + strings.TrimSpace(string(id))))
	n := int(f.Sum32() % 120)
	return 3 + n/60, n % 60
}

// UpdateServiceUnit runs the update job once. Unlike the scan it may write
// the directory of the binary, and only that.
func UpdateServiceUnit(o Options) string {
	return `# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=wpatrol: install new releases allowed by update.auto
Documentation=https://github.com/encodia/wpatrol
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + o.Binary + ` ` + UpdateCommand + `
TimeoutStartSec=20min
Nice=19
IOSchedulingClass=idle
MemoryMax=256M
StateDirectory=wpatrol
StateDirectoryMode=0700
UMask=0022
# The only place it writes besides its state: the new binary, and the
# previous one kept for --rollback.
ReadWritePaths=` + filepath.Dir(o.Binary) + `
` + strings.Replace(hardening, "# Hardening: wpatrol only needs to read files and reach the network.",
		"# Hardening: besides the binary, it only needs to read files and reach the network.", 1)
}

// UpdateTimerUnit runs the job daily at this machine's time.
func UpdateTimerUnit(o Options) string {
	return fmt.Sprintf(`# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=Install new wpatrol releases allowed by update.auto, daily at %02d:%02d (this server's time)

[Timer]
OnCalendar=*-*-* %02d:%02d:00
Persistent=true
AccuracySec=1min

[Install]
WantedBy=timers.target
`, o.UpdateHour, o.UpdateMinute, o.UpdateHour, o.UpdateMinute)
}

// UpdateJobInstalled reports whether the daily update job is scheduled.
func UpdateJobInstalled(root string, user bool) bool {
	if user {
		cur, err := Crontab.Read()
		return err == nil && strings.Contains(cur, UpdateCommand)
	}
	if _, err := os.Stat(filepath.Join(root, updateTimerFile)); err == nil {
		return true
	}
	data, err := os.ReadFile(filepath.Join(root, cronFile))
	return err == nil && strings.Contains(string(data), UpdateCommand)
}

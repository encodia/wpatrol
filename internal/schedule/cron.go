package schedule

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cronSlot is a minute and an hour in the server's time zone.
type cronSlot struct{ minute, hour int }

// cronSlots converts the times to the server's time zone. cron has no time
// zones, so when o.Timezone differs from the server's the times are
// converted for winter and for summer: when the two differ (daylight saving
// time does not change on the same dates, or only on one side) both slots are
// scheduled and the scan started by the wrong one exits at once (see
// ScheduledFlag). The second result is that flag's value ("" when not needed).
func cronSlots(o Options) ([]cronSlot, string) {
	var slots []cronSlot
	seen := map[cronSlot]bool{}
	addSlot := func(s cronSlot) {
		if !seen[s] {
			seen[s] = true
			slots = append(slots, s)
		}
	}
	loc, err := time.LoadLocation(o.Timezone)
	if o.Timezone == "" || err != nil {
		for _, t := range o.Times {
			h, m := parseHM(t)
			addSlot(cronSlot{m, h})
		}
		return slots, ""
	}
	year := now().Year()
	gate := false
	for _, t := range o.Times {
		h, m := parseHM(t)
		for _, month := range []time.Month{time.January, time.July} {
			local := time.Date(year, month, 15, h, m, 0, 0, loc).In(time.Local)
			s := cronSlot{local.Minute(), local.Hour()}
			if s != (cronSlot{m, h}) {
				gate = true
			}
			addSlot(s)
		}
	}
	sort.Slice(slots, func(i, j int) bool {
		if slots[i].hour != slots[j].hour {
			return slots[i].hour < slots[j].hour
		}
		return slots[i].minute < slots[j].minute
	})
	if !gate && len(slots) == len(o.Times) {
		return slots, "" // same time zone as the server
	}
	return slots, strings.Join(o.Times, ",") + "@" + o.Timezone
}

// now is replaced in tests.
var now = time.Now

func parseHM(t string) (int, int) {
	h, m, _ := strings.Cut(t, ":")
	hour, _ := strconv.Atoi(h)
	minute, _ := strconv.Atoi(m)
	return hour, minute
}

// ScheduledFlag is the hidden scan flag added to cron entries whose times
// were converted between time zones.
const ScheduledFlag = "scheduled"

// OutputFlag is the hidden scan flag that writes the output of a scan
// started by the user's crontab to a file.
const OutputFlag = "output-file"

// DueWindow is how late after a scheduled time a scan started by cron still
// runs.
const DueWindow = 30 * time.Minute

// Due reports whether a scan started at t matches one of the times of a
// ScheduledFlag value ("05:00,14:00@Europe/Rome").
func Due(value string, t time.Time) (bool, error) {
	times, zone, ok := strings.Cut(value, "@")
	if !ok {
		return false, fmt.Errorf("invalid --%s value %q", ScheduledFlag, value)
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return false, err
	}
	t = t.In(loc)
	for _, hm := range strings.Split(times, ",") {
		if !reTime.MatchString(hm) {
			return false, fmt.Errorf("invalid time %q in --%s", hm, ScheduledFlag)
		}
		h, m := parseHM(hm)
		for _, day := range []int{0, -1} { // a time just before midnight
			at := time.Date(t.Year(), t.Month(), t.Day()+day, h, m, 0, 0, loc)
			if d := t.Sub(at); d >= 0 && d < DueWindow {
				return true, nil
			}
		}
	}
	return false, nil
}

func scanCommand(o Options, gate string) string {
	cmd := o.Binary + " scan --notify --color never"
	if gate != "" {
		cmd += " --" + ScheduledFlag + " " + gate
	}
	return cmd
}

// ---------------------------------------------------------------- user crontab

// The user's crontab is shared with other entries: wpatrol only writes the
// lines between these markers.
const (
	cronBegin = "# BEGIN wpatrol (managed by \"wpatrol schedule install\": changes are overwritten)"
	cronEnd   = "# END wpatrol"
)

// Crontab reads and writes the user's crontab; replaced in tests.
var Crontab = struct {
	Read  func() (string, error)
	Write func(string) error
}{readCrontab, writeCrontab}

func readCrontab() (string, error) {
	if _, err := exec.LookPath("crontab"); err != nil {
		return "", errors.New("the crontab command is not available: schedule `wpatrol scan --notify` with your own scheduler")
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("crontab", "-l")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(strings.ToLower(stderr.String()), "no crontab") {
			return "", nil
		}
		return "", fmt.Errorf("crontab -l: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func writeCrontab(content string) error {
	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("crontab -: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UserCronBlock is the block written in the user's crontab. Without
// systemd's limits, the scan runs with the lowest CPU and, where ionice
// exists, I/O priority. wpatrol writes its output to o.Output (replaced at
// every run); errors that prevent even that reach cron, which mails them
// when MAILTO is set.
func UserCronBlock(o Options) string {
	slots, gate := cronSlots(o)
	prefix := "nice -n 19 "
	if p, err := exec.LookPath("ionice"); err == nil {
		prefix = p + " -c3 " + prefix
	}
	sink := ">/dev/null 2>&1"
	if o.Output != "" {
		sink = "--" + OutputFlag + " " + shellQuote(o.Output)
	}
	var b strings.Builder
	b.WriteString(cronBegin + "\n")
	fmt.Fprintf(&b, "# Daily scan at %s%s.\n", strings.Join(o.Times, ", "), zoneLabel(o.Timezone))
	for _, s := range slots {
		fmt.Fprintf(&b, "%d %d * * * %s%s %s\n", s.minute, s.hour, prefix, scanCommandQuoted(o, gate), sink)
	}
	b.WriteString("# Vulnerability feed, refreshed hourly at this server's minute (downloads at most once a day).\n")
	fmt.Fprintf(&b, "%d * * * * %s%s %s >/dev/null 2>&1\n", o.FeedMinute, prefix, shellQuote(o.Binary), FeedCommand)
	b.WriteString("# New releases allowed by update.auto, daily at this server's time (nothing happens while it is off).\n")
	fmt.Fprintf(&b, "%d %d * * * %s%s %s >/dev/null 2>&1\n", o.UpdateMinute, o.UpdateHour, prefix, shellQuote(o.Binary), UpdateCommand)
	b.WriteString(cronEnd + "\n")
	return b.String()
}

func scanCommandQuoted(o Options, gate string) string {
	q := o
	q.Binary = shellQuote(o.Binary)
	return scanCommand(q, gate)
}

// shellQuote quotes s for sh when it contains anything but safe characters.
func shellQuote(s string) string {
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:,@", r)) {
			safe = false
			break
		}
	}
	if safe && s != "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// replaceBlock returns crontab with the wpatrol block replaced by block
// ("" removes it), and whether a block was there.
func replaceBlock(crontab, block string) (string, bool) {
	var out []string
	found, inside := false, false
	for _, line := range strings.SplitAfter(crontab, "\n") {
		switch {
		case strings.HasPrefix(line, "# BEGIN wpatrol"):
			found, inside = true, true
		case inside && strings.HasPrefix(line, cronEnd):
			inside = false
		case !inside && line != "":
			out = append(out, line)
		}
	}
	res := strings.Join(out, "")
	if res != "" && !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res + block, found
}

func crontabOwner() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return strconv.Itoa(os.Geteuid())
}

// InstallUser writes the scan in the user's crontab, replacing an earlier
// one and keeping the user's other entries.
func InstallUser(o Options) (Result, error) {
	if err := o.Validate(); err != nil {
		return Result{}, err
	}
	cur, err := Crontab.Read()
	if err != nil {
		return Result{}, err
	}
	next, _ := replaceBlock(cur, UserCronBlock(o))
	if err := Crontab.Write(next); err != nil {
		return Result{}, err
	}
	return Result{Backend: "crontab", Files: []string{"crontab of " + crontabOwner()}}, nil
}

// RemoveUser removes the scan from the user's crontab.
func RemoveUser() ([]string, error) {
	cur, err := Crontab.Read()
	if err != nil {
		return nil, err
	}
	next, found := replaceBlock(cur, "")
	if !found {
		return nil, nil
	}
	if err := Crontab.Write(next); err != nil {
		return nil, err
	}
	return []string{"crontab of " + crontabOwner()}, nil
}

// InstalledUser returns the wpatrol lines of the user's crontab.
func InstalledUser() []string {
	cur, err := Crontab.Read()
	if err != nil {
		return nil
	}
	var lines []string
	inside := false
	for _, line := range strings.Split(cur, "\n") {
		switch {
		case strings.HasPrefix(line, "# BEGIN wpatrol"):
			inside = true
		case strings.HasPrefix(line, cronEnd):
			inside = false
		case inside && line != "" && !strings.HasPrefix(line, "#"):
			lines = append(lines, line)
		}
	}
	return lines
}

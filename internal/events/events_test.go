package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

func report(fs []findings.Finding, errs []findings.CheckError) checks.Report {
	return checks.Report{
		Sites:    []discovery.Site{{WebRoot: "/srv/a", Name: "a"}, {WebRoot: "/srv/b", Name: "b"}},
		Findings: fs, Errors: errs,
	}
}

func kinds(evs []Event) string {
	var out []string
	for _, e := range evs {
		s := e.Event
		if e.Message != "" {
			s += " " + e.Message
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestBuild(t *testing.T) {
	st := &State{Problems: map[string]Problem{}}
	t0 := time.Date(2026, 11, 12, 3, 0, 0, 0, time.UTC)
	run := func(at time.Time) Run {
		return Run{Server: "web-01", Version: "1.0.0", Start: at.Add(-time.Minute), End: at}
	}
	shell := findings.Finding{Severity: findings.Critical, Check: "uploads-php", Site: "/srv/a", Path: "/srv/a/x.php", Message: "PHP file in uploads"}
	admin := findings.Finding{Severity: findings.High, Check: "admin-users", Site: "/srv/b", Message: "new administrator"}
	dbErr := findings.CheckError{Check: "admin-users", Site: "/srv/b", Message: "database unreachable"}

	evs := Build(st, report([]findings.Finding{shell, admin}, nil), run(t0))
	if got := kinds(evs); got != "scan; finding.new PHP file in uploads; finding.new new administrator" {
		t.Errorf("first scan: %s", got)
	}
	s := evs[0]
	if *s.Sites != 2 || s.Findings["critical"] != 1 || s.Findings["high"] != 1 || *s.DurationMS != 60000 || s.App != "wpatrol" || s.Server != "web-01" {
		t.Errorf("scan event: %+v", s)
	}
	if evs[1].SiteName != "a" || evs[1].Severity != "critical" || !evs[1].FirstSeen.Equal(t0) {
		t.Errorf("finding event: %+v", evs[1])
	}

	// Same problems: only the summary.
	if got := kinds(Build(st, report([]findings.Finding{shell, admin}, nil), run(t0.Add(time.Hour)))); got != "scan" {
		t.Errorf("same problems: %s", got)
	}

	// The database cannot be read: the administrator is not resolved.
	t2 := t0.Add(2 * time.Hour)
	evs = Build(st, report([]findings.Finding{shell}, []findings.CheckError{dbErr}), run(t2))
	if got := kinds(evs); got != "scan; unchecked.new database unreachable" {
		t.Errorf("check failed: %s", got)
	}

	// Everything fixed.
	evs = Build(st, report(nil, nil), run(t0.Add(3*time.Hour)))
	got := kinds(evs)
	for _, want := range []string{"finding.resolved PHP file in uploads", "finding.resolved new administrator", "unchecked.resolved database unreachable"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	for _, e := range evs[1:] {
		if e.Event == "finding.resolved" && e.Message == shell.Message && (!e.FirstSeen.Equal(t0) || e.Path != shell.Path || e.Severity != "critical") {
			t.Errorf("resolved event: %+v", e)
		}
	}
	if len(st.Problems) != 0 {
		t.Errorf("state not empty: %v", st.Problems)
	}
}

type failing struct{}

func (failing) Write([]Event) error { return errors.New("disk full") }

func TestRecordAndFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "log", "events.json")
	rep := report([]findings.Finding{{Severity: findings.Medium, Check: "hardening", Site: "/srv/a", Message: "debug <on> & visible"}}, nil)
	run := Run{Server: "s", Version: "v", Start: time.Now(), End: time.Now()}

	// A failed output: the state is not saved, the events come again.
	if _, err := Record(dir, rep, run, []Output{File{Path: file}, failing{}}); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(dir, StateFile)); err == nil {
		t.Error("state saved after a failure")
	}
	n, err := Record(dir, rep, run, []Output{File{Path: file}})
	if err != nil || n != 2 {
		t.Fatalf("%d events, %v", n, err)
	}
	f, _ := os.Open(file)
	defer f.Close()
	sc := bufio.NewScanner(f)
	lines := 0
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		lines++
	}
	if lines != 4 {
		t.Errorf("%d lines", lines)
	}
	if data, _ := os.ReadFile(file); !strings.Contains(string(data), `"debug <on> & visible"`) {
		t.Errorf("HTML escaped: %s", data)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

func TestFileRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	f := File{Path: path, MaxSize: 300, Keep: 2}
	ev := []Event{{App: "wpatrol", Event: "scan", Message: strings.Repeat("x", 100)}}
	for i := 0; i < 10; i++ {
		if err := f.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{path, path + ".1", path + ".2"} {
		info, err := os.Stat(p)
		if err != nil || info.Size() > 300 {
			t.Errorf("%s: %v %v", p, info, err)
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("more copies than kept")
	}
}

func TestSyslog(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "log.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Skip(err)
	}
	defer conn.Close()
	out := Syslog{Dial: func() (*syslog.Writer, error) {
		return syslog.Dial("unixgram", sock, syslog.LOG_INFO|syslog.LOG_DAEMON, "wpatrol")
	}}
	evs := []Event{
		{App: "wpatrol", Event: "finding.new", Severity: "critical", Message: strings.Repeat("è", 1500)},
		{App: "wpatrol", Event: "finding.resolved", Severity: "critical", Message: "fixed"},
	}
	if err := out.Write(evs); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	for i, wantPri := range []string{"<26>", "<30>"} { // daemon (3*8) + crit (2) / info (6)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		msg := string(buf[:n])
		if !strings.HasPrefix(msg, wantPri) || !strings.Contains(msg, "wpatrol[") {
			t.Errorf("message %d: %.80s", i, msg)
		}
		j := strings.Index(msg, "{")
		var e Event
		if err := json.Unmarshal([]byte(strings.TrimSpace(msg[j:])), &e); err != nil {
			t.Errorf("message %d not JSON: %v", i, err)
		}
		if i == 0 && (len(e.Message) > 2010 || !strings.HasSuffix(e.Message, "…")) {
			t.Errorf("long message not cut: %d", len(e.Message))
		}
	}
}

// A deployment changes the release of a site: no event for its problems.
func TestBuildAcrossDeployments(t *testing.T) {
	st := &State{Problems: map[string]Problem{}}
	at := func(release string) findings.Finding {
		site := "/srv/app/releases/" + release + "/public"
		return findings.Finding{Severity: findings.Critical, Check: "sensitive-files", Site: site, Path: site + "/.env", Message: "env"}
	}
	now := time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC)
	run := Run{Server: "web-01", Version: "1.0.0", Start: now, End: now}
	Build(st, report([]findings.Finding{at("160")}, nil), run)
	if got := kinds(Build(st, report([]findings.Finding{at("161")}, nil), run)); got != "scan" {
		t.Errorf("after a deployment: %s", got)
	}
}

func TestBuildFollowsTheProblem(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	f := findings.Finding{Severity: findings.High, Check: "vulnerabilities", Site: "/srv/a", Key: "plugin shop", Message: "20 known"}
	// The state of an earlier version.
	st := &State{Problems: map[string]Problem{f.MessageIdentity(): {Severity: "high", Check: f.Check, Site: f.Site, Message: f.Message, FirstSeen: t0}}}
	build := func(fs ...findings.Finding) []Event {
		return Build(st, report(fs, nil), Run{End: t0.Add(time.Hour)})
	}
	if got := kinds(build(f)); got != "scan" {
		t.Errorf("after the update: %s", got)
	}
	f.Message = "21 known"
	if got := kinds(build(f)); got != "scan" {
		t.Errorf("one more vulnerability: %s", got)
	}
	f.Severity = findings.Critical
	evs := build(f)
	if got := kinds(evs); got != "scan; finding.new 21 known" {
		t.Fatalf("worse: %s", got)
	}
	if e := evs[1]; e.Severity != "critical" || !e.FirstSeen.Equal(t0) || e.ID != f.Identity() {
		t.Errorf("event: %+v", e)
	}
	evs = build()
	if got := kinds(evs); got != "scan; finding.resolved 21 known" {
		t.Fatalf("resolved: %s", got)
	}
	if evs[1].ID != f.Identity() {
		t.Errorf("the ID changed: %+v", evs[1])
	}
}

func TestEventDetails(t *testing.T) {
	rep := report([]findings.Finding{{Severity: findings.High, Check: "vulnerabilities", Site: "/srv/a", Key: "k", Message: "m",
		Details: findings.Details{Title: "Update Shop to 2.0", CVSS: 9.8}}}, nil)
	rep.Sites[0].Owner = "acme"
	st := &State{Problems: map[string]Problem{}}
	Build(st, rep, Run{})
	evs := Build(st, report(nil, nil), Run{})
	if len(evs) != 2 {
		t.Fatalf("%d events", len(evs))
	}
	data, err := json.Marshal(evs[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"event":"finding.resolved"`, `"message":"m"`, `"owner":"acme"`, `"title":"Update Shop to 2.0"`, `"cvss":9.8`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %s in %s", want, data)
		}
	}
}

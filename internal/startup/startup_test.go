package startup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var plan = Plan{Exe: "/opt/whitehat/whitehat", Env: "/home/pat/my $5 100% folder", Host: "pc1", Model: "llama3.1:8b", User: "pat", Home: "/home/pat"}

// trial is a computer whose systemctl or launchctl a test answers for.
func trial(t *testing.T, launchd bool, answer func(args []string) (string, error)) (*System, *[]string) {
	t.Helper()
	var ran []string
	s := &System{launchd: launchd, dir: t.TempDir(), write: func(p string, b []byte) error { return os.WriteFile(p, b, 0o644) }}
	s.run = func(_ context.Context, args ...string) (string, error) {
		ran = append(ran, strings.Join(args, " "))
		if answer != nil {
			return answer(args)
		}
		return "", nil
	}
	return s, &ran
}

// What is written for a job is read back as the same command, and counts as
// whitehat's own for that folder and no other.
func TestFilesAreReadBack(t *testing.T) {
	for _, launchd := range []bool{false, true} {
		s, _ := trial(t, launchd, nil)
		for _, j := range plan.Jobs() {
			var program, args, user string
			if launchd {
				program, args, user = parsePlist([]byte(plistOf(j, plan)))
			} else {
				program, args, user = parseUnit(unitOf(j, plan))
			}
			want := "pat"
			if j.Root {
				want = ""
			}
			if program != plan.Exe || args != Line(j.Args) || user != want {
				t.Errorf("launchd %v, %s: %q %q as %q", launchd, j.Name, program, args, user)
			}
			if !Own(program, args, plan.Exe, plan.Env) {
				t.Errorf("%s: not its own: %s", j.Name, args)
			}
			if Own(program, args, plan.Exe, "/home/sam/whitehat") || Own("/tmp/whitehat", args, plan.Exe, plan.Env) || Own(program, args+" ; x", plan.Exe, plan.Env) {
				t.Errorf("%s: another command counts as its own", j.Name)
			}
			if n := len(s.files(j, plan)); launchd && n != 1 || !launchd && (n == 1) != j.Keeps {
				t.Errorf("%s: %d files", j.Name, n)
			}
		}
	}
}

func TestUnits(t *testing.T) {
	jobs := plan.Jobs()
	for i, want := range map[int][]string{
		0: {"\nRestart=always\n", "\nEnvironment=HOME=/root\n", "\nWantedBy=multi-user.target\n", "\nRequiresMountsFor=\"/home/pat/my $5 100%% folder\"\n",
			"\nExecStart=/opt/whitehat/whitehat watch -env \"/home/pat/my $$5 100%% folder\" -host pc1\n"},
		1: {"\nType=oneshot\n", "\nTimeoutStartSec=60min\n", " remediate -apply -auto -env "},
		2: {"\nUser=pat\n", " -model 'llama3.1:8b'\n"},
		3: {"\nUser=pat\n", "\nRestart=always\n", " agent -news -every 5m -env "},
	} {
		text := unitOf(jobs[i], plan)
		for _, s := range want {
			if !strings.Contains(text, s) {
				t.Errorf("%s: without %q:\n%s", jobs[i].Name, s, text)
			}
		}
		if jobs[i].Root == strings.Contains(text, "User=") {
			t.Errorf("%s runs as the wrong one:\n%s", jobs[i].Name, text)
		}
	}
	for i, want := range map[int]string{1: "*-*-* *:05:00", 2: "*-*-* *:20:00", 4: "*-*-* 07:00:00", 5: "Mon *-*-* 07:15:00", 6: "*-*-01 07:30:00"} {
		if text := timerOf(jobs[i]); !strings.Contains(text, "\nOnCalendar="+want+"\n") || strings.Contains(text, "OnBootSec") != (i < 3) {
			t.Errorf("%s:\n%s", jobs[i].Name, text)
		}
	}
}

func TestPlists(t *testing.T) {
	p := plan
	p.Env = "/Users/pat/a & <b>"
	jobs := p.Jobs()
	watch, round, weekly := plistOf(jobs[0], p), plistOf(jobs[2], p), plistOf(jobs[5], p)
	for text, want := range map[string][]string{
		watch:  {"<string>whitehat.live-watch</string>", "<key>KeepAlive</key>\n\t<true/>", "<key>RunAtLoad</key>", "<string>/Users/pat/a &amp; &lt;b&gt;</string>", "<string>/var/root</string>"},
		round:  {"<key>UserName</key>\n\t<string>pat</string>", "<key>Minute</key>\n\t\t<integer>20</integer>", "<key>RunAtLoad</key>", "<string>/home/pat</string>"},
		weekly: {"<key>Weekday</key>\n\t\t<integer>1</integer>", "<key>Hour</key>\n\t\t<integer>7</integer>"},
	} {
		for _, s := range want {
			if !strings.Contains(text, s) {
				t.Errorf("without %q:\n%s", s, text)
			}
		}
	}
	if strings.Contains(watch, "UserName") || strings.Contains(weekly, "RunAtLoad") || strings.Contains(round, "<key>Hour</key>") {
		t.Error("a job says more than it should")
	}
	// A file that names another program first, or is none, is not read.
	for _, text := range []string{strings.Replace(watch, "\t<key>ProgramArguments</key>", "\t<key>Program</key>\n\t<string>/tmp/x</string>\n\t<key>ProgramArguments</key>", 1), "bplist00", ""} {
		if program, _, _ := parsePlist([]byte(text)); program != "" {
			t.Errorf("read: %q", program)
		}
	}
}

func TestCheck(t *testing.T) {
	if err := plan.Check("linux"); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Plan){
		"a relative folder":      func(p *Plan) { p.Env = "whitehat" },
		"a line break":           func(p *Plan) { p.Env = "/home/pat/a\nExecStartPre=/tmp/x" },
		"a quote":                func(p *Plan) { p.Env = `/home/pat/a" -x "b` },
		"a backslash":            func(p *Plan) { p.Env = `/home/pat/a\` },
		"a host that is a word":  func(p *Plan) { p.Host = "pc1 -x" },
		"a model that is more":   func(p *Plan) { p.Model = "m'; x" },
		"a name with a newline":  func(p *Plan) { p.User = "pat\nExecStart=x" },
		"no name":                func(p *Plan) { p.User = "" },
		"a name like an option":  func(p *Plan) { p.User = "-x" },
		"a home that is no path": func(p *Plan) { p.Home = "" },
	} {
		p := plan
		change(&p)
		if p.Check("linux") == nil {
			t.Errorf("%s was taken", name)
		}
	}
	// macOS keeps programs that start by themselves out of some folders.
	p := plan
	p.Home = "/Users/pat"
	for env, ok := range map[string]bool{"/Users/pat/whitehat": true, "/Users/pat/documents/w": false, "/Users/pat/Desktop": false, "/Users/pat/Downloads2": true, "/Users/pat/Library/Mobile Documents/x": false} {
		p.Env = env
		if err := p.Check("darwin"); (err == nil) != ok {
			t.Errorf("%s: %v", env, err)
		}
		if p.Check("linux") != nil {
			t.Errorf("%s was refused on Linux", env)
		}
	}
}

func TestSystemd(t *testing.T) {
	show := ""
	s, ran := trial(t, false, func(args []string) (string, error) {
		if args[0] == "show" {
			return show, nil
		}
		return "", nil
	})
	ctx := context.Background()
	if tasks, err := s.Tasks(ctx); err != nil || tasks != nil || len(*ran) != 0 {
		t.Fatalf("nothing registered: %v, %v, %q", tasks, err, *ran)
	}
	var out bytes.Buffer
	if err := s.Register(ctx, &out, plan); err != nil {
		t.Fatal(err)
	}
	if (*ran)[0] != "daemon-reload" || !slices.Contains(*ran, "enable whitehat-live-watch.service") || !slices.Contains(*ran, "restart whitehat-live-watch.service") ||
		!slices.Contains(*ran, "enable whitehat-auto-remediation.timer") || slices.Contains(*ran, "enable whitehat-auto-remediation.service") {
		t.Errorf("%q", *ran)
	}
	if n := strings.Count(out.String(), "registered: "); n != 7 {
		t.Errorf("%d:\n%s", n, out.String())
	}

	show = `Id=whitehat-live-watch.service
LoadState=loaded
UnitFileState=enabled
ActiveState=active
SubState=running
Result=success
ExecMainStatus=0
ExecMainStartTimestamp=Thu 2026-12-17 10:00:05 UTC
DropInPaths=

Id=whitehat-auto-remediation.service
UnitFileState=static
ActiveState=failed
SubState=failed
Result=exit-code
ExecMainStatus=1
ExecMainStartTimestamp=Thu 2026-12-17 09:05:00 UTC

Id=whitehat-auto-remediation.timer
UnitFileState=enabled
ActiveState=active

Id=whitehat-agent-round.service
ActiveState=activating
SubState=start
Result=success

Id=whitehat-agent-round.timer
UnitFileState=enabled
ActiveState=active

Id=whitehat-threat-news.service
UnitFileState=enabled
ActiveState=activating
SubState=auto-restart
Result=signal
ExecMainStatus=9
DropInPaths=/etc/systemd/system/whitehat-threat-news.service.d/override.conf

Id=whitehat-daily-report.service
ActiveState=inactive
Result=success

Id=whitehat-daily-report.timer
UnitFileState=disabled
ActiveState=inactive
`
	tasks, err := s.Tasks(ctx)
	if err != nil || len(tasks) != 7 {
		t.Fatalf("%v, %+v", err, tasks)
	}
	watch, alone, round, news, daily := tasks[0], tasks[1], tasks[2], tasks[3], tasks[4]
	if watch.State != "Running" || !watch.Boot || watch.Last != "2026-12-17T10:00:05Z" || watch.Result != 0 || watch.User != "" {
		t.Errorf("%+v", watch)
	}
	if alone.State != "Ready" || alone.Result != 1 || alone.Ended != "" || alone.Last == "" {
		t.Errorf("%+v", alone)
	}
	if round.State != "Running" || round.User != "pat" {
		t.Errorf("%+v", round)
	}
	if news.State != "Ready" || news.Result != -1 || news.Ended != "signal" || Own(news.Program, news.Arguments, plan.Exe, plan.Env) {
		t.Errorf("a service that a file beside it changes: %+v", news)
	}
	if daily.State != "Disabled" {
		t.Errorf("%+v", daily)
	}

	*ran = nil
	s.Start(ctx, Watch)
	s.Start(ctx, Round)
	if !slices.Equal(*ran, []string{"--no-block restart whitehat-live-watch.service", "--no-block start whitehat-agent-round.service"}) {
		t.Errorf("%q", *ran)
	}
	out.Reset()
	if err := s.Remove(ctx, &out); err != nil || strings.Count(out.String(), "removed: ") != 7 {
		t.Errorf("%v\n%s", err, out.String())
	}
	if left, _ := os.ReadDir(s.dir); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}

func TestLaunchd(t *testing.T) {
	loaded, off, slow := map[string]bool{}, "", 0
	states := map[string]string{}
	s, ran := trial(t, true, nil)
	s.run = func(_ context.Context, args ...string) (string, error) {
		*ran = append(*ran, strings.Join(args, " "))
		name := strings.TrimPrefix(args[len(args)-1], "system/")
		switch args[0] {
		case "print-disabled":
			return off, nil
		case "print":
			if !loaded[name] {
				return "", errors.New("exit status 113")
			}
			return states[name], nil
		case "bootout":
			delete(loaded, name)
		case "bootstrap":
			if slow > 0 { // launchd still clears the one before away
				slow--
				return "", errors.New("exit status 5")
			}
			loaded[strings.TrimSuffix(filepath.Base(args[2]), ".plist")] = true
		}
		return "", nil
	}
	ctx := context.Background()
	slow = 2
	for range 2 { // the second time they are there already
		if err := s.Register(ctx, &bytes.Buffer{}, plan); err != nil || len(loaded) != 7 {
			t.Fatalf("%v, %v", err, loaded)
		}
	}
	states = map[string]string{
		"whitehat.live-watch":       "system/whitehat.live-watch = {\n\tactive count = 1\n\tstate = running\n\truns = 2\n\tlast terminating signal = Killed: 9\n\tendpoints = {\n\t\tstate = active\n\t}\n}\n",
		"whitehat.auto-remediation": "x = {\n\tstate = not running\n\truns = 5\n\tlast exit code = 1\n}\n",
		"whitehat.agent-round":      "x = {\n\tstate = not running\n\truns = 0\n\tlast exit code = (never exited)\n}\n",
		"whitehat.threat-news":      "x = {\n\tstate = spawn scheduled\n\truns = 9\n\tlast terminating signal = Segmentation fault: 11\n}\n",
	}
	delete(loaded, "whitehat.daily-report")
	off = "\tdisabled services = {\n\t\t\"whitehat.agent-round\" => disabled\n\t\t\"com.example\" => enabled\n\t}\n"
	tasks, err := s.Tasks(ctx)
	if err != nil || len(tasks) != 7 {
		t.Fatalf("%v, %+v", err, tasks)
	}
	for i, want := range []Task{
		{State: "Running", Boot: true, Runs: 2},
		{State: "Ready", Boot: true, Runs: 5, Result: 1},
		{State: "Ready"},
		{State: "Ready", Boot: true, Runs: 9, Result: -1, Ended: "signal: Segmentation fault: 11"},
		{State: "Disabled"},
	} {
		g := tasks[i]
		g.Name, g.Program, g.Arguments, g.User = "", "", "", ""
		if g != want {
			t.Errorf("%s: %+v, want %+v", tasks[i].Name, g, want)
		}
	}
	*ran = nil
	s.Start(ctx, News)
	s.Start(ctx, Alone)
	if !slices.Equal(*ran, []string{"kickstart -k system/whitehat.threat-news", "kickstart system/whitehat.auto-remediation"}) {
		t.Errorf("%q", *ran)
	}
	if err := s.Remove(ctx, &bytes.Buffer{}); err != nil || len(loaded) != 0 {
		t.Errorf("%v, %v", err, loaded)
	}
	if left, _ := os.ReadDir(s.dir); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}

// launchd may hold a job back for a minute before it starts it again, and
// kickstart waits for that; other calls get a minute.
func TestLimit(t *testing.T) {
	if limit([]string{"kickstart", "-k", "system/whitehat.threat-news"}) <= time.Minute+30*time.Second {
		t.Error("kickstart is cut off while launchd holds the job back")
	}
	if limit([]string{"print", "system/whitehat.live-watch"}) != time.Minute || limit(nil) != time.Minute {
		t.Error("other calls")
	}
}

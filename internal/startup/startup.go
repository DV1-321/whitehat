// Package startup has whitehat start with a Linux or macOS computer, as the
// scheduled tasks do on Windows (scripts/Schedule-Reports.ps1): as units of
// systemd, or as jobs of launchd.
//
// The jobs have the names the tasks have on Windows, and do the same: the
// live watch and the hourly look at protections, updates and whitehat itself
// run as root from power-on; the agent's round, the check for news about
// attacks and the reports run as the person whose environment folder it is,
// with no more rights than that person has.
//
// Everything here is written into folders only root can change, and starts
// only the installed whitehat, which only root can change either. What a job
// is told to do is put together here, from the two paths, a host name and a
// model name of a narrow shape; nothing else gets into it.
package startup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// The names of the jobs, the same as those of the tasks on Windows.
const (
	Watch   = "whitehat live watch"
	Alone   = "whitehat auto remediation"
	Round   = "whitehat agent round"
	News    = "whitehat threat news"
	Daily   = "whitehat daily report"
	Weekly  = "whitehat weekly report"
	Monthly = "whitehat monthly report"
)

// Plan is what the jobs are made for.
type Plan struct {
	Exe   string // the installed whitehat
	Env   string // the environment folder
	Host  string // this computer's name in the charter
	Model string // the local model for the agent's round, or ""
	User  string // whose folder it is: the jobs that need no root run as them
	Home  string // their home folder
}

// Job is one of whitehat's own jobs.
type Job struct {
	Name  string
	Args  []string // what whitehat is asked to do
	Root  bool     // it runs as root, else as the person
	Keeps bool     // it keeps running, and is started again when it ends

	// When a job that does not keep running is started: every hour when Hour
	// is under 0, else at that time every day, on Mondays, or on the first of
	// the month.
	Hour, Minute     int
	Monday, MonthOne bool
	Minutes          int // the longest it may take
}

// Jobs are the jobs of a plan.
func (p Plan) Jobs() []Job {
	env := []string{"-env", p.Env}
	model := []string{}
	if p.Model != "" {
		model = []string{"-model", p.Model}
	}
	args := func(words string, more ...[]string) []string {
		out := strings.Fields(words)
		for _, m := range more {
			out = append(out, m...)
		}
		return out
	}
	return []Job{
		{Name: Watch, Args: args("watch", env, []string{"-host", p.Host}), Root: true, Keeps: true},
		{Name: Alone, Args: args("remediate -apply -auto", env), Root: true, Hour: -1, Minute: 5, Minutes: 60},
		{Name: Round, Args: args("agent", env, model), Hour: -1, Minute: 20, Minutes: 45},
		{Name: News, Args: args("agent -news -every 5m", env, model), Keeps: true},
		{Name: Daily, Args: args("report -period daily -assess -pdf", env), Hour: 7, Minutes: 30},
		{Name: Weekly, Args: args("report -period weekly -pdf", env), Hour: 7, Minute: 15, Monday: true, Minutes: 30},
		{Name: Monthly, Args: args("report -period monthly -pdf", env), Hour: 7, Minute: 30, MonthOne: true, Minutes: 30},
	}
}

// names are all jobs whitehat has ever set up here.
var names = []string{Watch, Alone, Round, News, Daily, Weekly, Monthly}

// short is a job's name in a file name: live-watch.
func short(name string) string {
	return strings.ReplaceAll(strings.TrimPrefix(name, "whitehat "), " ", "-")
}

// Named is the job a file of systemd or launchd is for, by the file's name
// ("whitehat-live-watch.service", "whitehat.live-watch.plist"), or "". That
// the file is whitehat's own is for health.Own to say: anybody may use a name.
func Named(file string) string {
	for _, n := range names {
		if file == unit(n) || file == plist(n) {
			return n
		}
	}
	return ""
}

// Line writes what whitehat is asked to do as one line, the way the tasks on
// Windows have it: the folder in double quotes, the model in single ones.
func Line(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		switch {
		case i > 0 && args[i-1] == "-env":
			a = `"` + a + `"`
		case i > 0 && args[i-1] == "-model":
			a = "'" + a + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// Own reports whether a job's program and line are exactly what whitehat
// writes for the program want and the folder env.
func Own(program, line, want, env string) bool {
	if want == "" || env == "" || program != want {
		return false
	}
	e := regexp.QuoteMeta(`-env "` + env + `"`)
	const host, model = ` -host [a-z0-9][a-z0-9._-]{0,62}`, `(?: -model '[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}')?`
	return regexp.MustCompile(`^(?:watch ` + e + host + `|remediate -apply -auto ` + e + `|agent(?: -news -every 5m)? ` + e + model +
		`|report -period (?:daily -assess|weekly|monthly) -pdf ` + e + `)$`).MatchString(line)
}

// Task is a job as this computer has it now.
type Task struct {
	Name      string
	State     string // Ready, Running, Disabled
	Program   string
	Arguments string // as Line writes them
	User      string // "" for root
	Result    int64  // the code its last run ended with; 0 also when it is not known
	Ended     string // how its last run ended when that was not with a code of its own
	Last      string // when it last ran, RFC 3339, or ""; a Mac does not say
	Runs      int    // how often it ran since the computer started; only a Mac says
	Boot      bool   // it starts with the computer
}

// System is what starts programs by themselves on this computer.
type System struct {
	launchd bool
	dir     string // where its files lie
	run     func(ctx context.Context, args ...string) (string, error)
	write   func(path string, b []byte) error
	wait    time.Duration
}

// ErrNone is for a Linux without systemd.
var ErrNone = errors.New("this Linux has no systemd, which is what starts whitehat by itself")

// Here is this computer's.
func Here() (*System, error) {
	switch runtime.GOOS {
	case "linux":
		if st, err := os.Stat("/run/systemd/system"); err != nil || !st.IsDir() {
			return nil, ErrNone
		}
		return &System{dir: "/etc/systemd/system", run: command("/usr/bin/systemctl", "/bin/systemctl"), write: put, wait: time.Second}, nil
	case "darwin":
		return &System{launchd: true, dir: "/Library/LaunchDaemons", run: command("/bin/launchctl"), write: put, wait: time.Second}, nil
	}
	return nil, errors.New("whitehat starts with the computer on Windows, Linux and macOS")
}

func put(path string, b []byte) error { return safefile.WriteThrough(path, b, 0o644) }

// limit is how long a call of launchctl or systemctl may take. launchd starts
// a job that keeps running no sooner than a minute after it last started it
// (ThrottleInterval), and kickstart waits for that: right after the computer
// was switched on, or when the job had just ended by itself, a minute was
// found to be too short on a Mac.
func limit(args []string) time.Duration {
	if len(args) > 0 && args[0] == "kickstart" {
		return 3 * time.Minute
	}
	return time.Minute
}

// command runs the first of programs that is there, by its whole path, in
// plain words and with times in UTC.
func command(programs ...string) func(ctx context.Context, args ...string) (string, error) {
	return func(ctx context.Context, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, limit(args))
		defer cancel()
		program := programs[0]
		for _, p := range programs {
			if _, err := os.Stat(p); err == nil {
				program = p
				break
			}
		}
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "TZ=UTC", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		if err != nil {
			said := strings.Join(strings.Fields(string(out)), " ")
			if len(said) > 300 {
				said = wording.Cut(said, 300)
			}
			return string(out), fmt.Errorf("%s %s: %v: %s", filepath.Base(program), strings.Join(args, " "), err, said)
		}
		return string(out), nil
	}
}

var (
	hostRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)
	userRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)
)

// Check says why the jobs cannot be made for a plan, or nil.
func (p Plan) Check(goos string) error {
	for _, path := range []string{p.Exe, p.Env, p.Home} {
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("%q is not a whole path", path)
		}
		if strings.ContainsAny(path, "'\"\\‘’‚‛“”„") || strings.IndexFunc(path, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\uFFFD' }) >= 0 {
			return fmt.Errorf("the path %q has a quote, a backslash or a line break in it, which cannot be put into a job", path)
		}
	}
	switch {
	case !hostRe.MatchString(p.Host):
		return fmt.Errorf("%q is not a host name as the charter writes it", p.Host)
	case p.Model != "" && !modelRe.MatchString(p.Model):
		return fmt.Errorf("%q is not a model's name as \"ollama list\" shows it", p.Model)
	case !userRe.MatchString(p.User):
		return fmt.Errorf("%q is not an account name that can be put into a job", p.User)
	}
	if goos == "darwin" {
		// macOS lets no program that runs by itself read these without a
		// question nobody is there to answer.
		for _, d := range []string{"Documents", "Desktop", "Downloads", "Library/Mobile Documents"} {
			if d = strings.ToLower(p.Home + "/" + d); strings.HasPrefix(strings.ToLower(p.Env)+"/", d+"/") {
				return fmt.Errorf("macOS does not let programs that start by themselves read %s. Move the environment folder %s to another place, for example %s/whitehat, and name it with -env", d, p.Env, p.Home)
			}
		}
	}
	return nil
}

// Register sets up every job of the plan and starts those that keep running.
// It needs root. What is there already is replaced.
func (s *System) Register(ctx context.Context, w io.Writer, p Plan) error {
	jobs := p.Jobs()
	for _, j := range jobs {
		for name, b := range s.files(j, p) {
			if err := s.write(filepath.Join(s.dir, name), b); err != nil {
				return err
			}
		}
	}
	if !s.launchd {
		if _, err := s.run(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	for _, j := range jobs {
		if err := s.begin(ctx, j); err != nil {
			return fmt.Errorf("%s was not registered: %w", j.Name, err)
		}
		fmt.Fprintf(w, "registered: %s (%s)\n", j.Name, j.when())
	}
	return nil
}

func (j Job) when() string {
	who := ", without root's rights"
	if j.Root {
		who = ", as root"
	}
	switch at := fmt.Sprintf("%02d:%02d", j.Hour, j.Minute); {
	case j.Keeps:
		return "from power-on, and it keeps running" + who
	case j.Hour < 0:
		return "every hour, and after power-on" + who
	case j.Monday:
		return "Mondays at " + at + who
	case j.MonthOne:
		return "the first of the month at " + at + who
	default:
		return "every day at " + at + who
	}
}

// begin has the system take up a job whose files are in place.
func (s *System) begin(ctx context.Context, j Job) error {
	if !s.launchd {
		u := unit(j.Name)
		if !j.Keeps {
			u = timer(j.Name)
		}
		if _, err := s.run(ctx, "enable", u); err != nil {
			return err
		}
		_, err := s.run(ctx, "restart", u)
		return err
	}
	if err := s.out(ctx, j.Name); err != nil {
		return err
	}
	if _, err := s.run(ctx, "enable", "system/"+label(j.Name)); err != nil {
		return err
	}
	// launchd may still be clearing the job away that was there before.
	var err error
	for try := 0; try < 10; try++ {
		if _, err = s.run(ctx, "bootstrap", "system", filepath.Join(s.dir, plist(j.Name))); err == nil {
			return nil
		}
		if !s.sleep(ctx) {
			return ctx.Err()
		}
	}
	return err
}

// out takes a job out of launchd, and waits until it is gone.
func (s *System) out(ctx context.Context, name string) error {
	target := "system/" + label(name)
	for try := 0; try < 20; try++ {
		if _, err := s.run(ctx, "print", target); err != nil {
			return ctx.Err() // it is not there
		}
		s.run(ctx, "bootout", target)
		if !s.sleep(ctx) {
			return ctx.Err()
		}
	}
	return fmt.Errorf("launchd did not end %s", label(name))
}

func (s *System) sleep(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(s.wait):
		return true
	}
}

// Remove ends every job and takes its files away. It needs root.
func (s *System) Remove(ctx context.Context, w io.Writer) error {
	var left []string
	for _, n := range names {
		files := []string{plist(n)}
		if !s.launchd {
			files = []string{timer(n), unit(n)}
		}
		there := false
		for _, f := range files {
			if _, err := os.Lstat(filepath.Join(s.dir, f)); err != nil {
				continue
			}
			there = true
			var err error
			if s.launchd {
				err = s.out(ctx, n)
			} else {
				_, err = s.run(ctx, "disable", "--now", f)
			}
			if err == nil {
				err = os.Remove(filepath.Join(s.dir, f))
			}
			if err != nil {
				left = append(left, n+" ("+err.Error()+")")
			}
		}
		if there {
			fmt.Fprintln(w, "removed:", n)
		}
	}
	if !s.launchd {
		if _, err := s.run(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	if left != nil {
		return fmt.Errorf("not removed: %s", strings.Join(left, "; "))
	}
	return nil
}

// Start starts a job now: one that keeps running is ended first and starts
// as the program that is installed now. It needs root.
func (s *System) Start(ctx context.Context, name string) error {
	keeps := name == Watch || name == News
	var err error
	switch {
	case s.launchd && keeps:
		_, err = s.run(ctx, "kickstart", "-k", "system/"+label(name))
	case s.launchd:
		_, err = s.run(ctx, "kickstart", "system/"+label(name))
	case keeps:
		_, err = s.run(ctx, "--no-block", "restart", unit(name))
	default:
		_, err = s.run(ctx, "--no-block", "start", unit(name))
	}
	return err
}

// Tasks lists the jobs that are set up on this computer.
func (s *System) Tasks(ctx context.Context) ([]Task, error) {
	var out []Task
	for _, n := range names {
		file := unit(n)
		if s.launchd {
			file = plist(n)
		}
		b, err := safefile.Read(filepath.Join(s.dir, file), 64<<10)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		t := Task{Name: n}
		if err == nil {
			if s.launchd {
				t.Program, t.Arguments, t.User = parsePlist(b)
			} else {
				t.Program, t.Arguments, t.User = parseUnit(string(b))
			}
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, nil
	}
	if s.launchd {
		return out, s.launchdState(ctx, out)
	}
	return out, s.systemdState(ctx, out)
}

// files are the files of a job, by name.
func (s *System) files(j Job, p Plan) map[string][]byte {
	if s.launchd {
		return map[string][]byte{plist(j.Name): []byte(plistOf(j, p))}
	}
	out := map[string][]byte{unit(j.Name): []byte(unitOf(j, p))}
	if !j.Keeps {
		out[timer(j.Name)] = []byte(timerOf(j))
	}
	return out
}

const madeBy = "Made by whitehat: whitehat tasks -register. To remove it: whitehat tasks -remove"

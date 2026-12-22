package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"whitehat/internal/health"
	"whitehat/internal/hostname"
	"whitehat/internal/startup"
)

// registerTrial is a computer whose tasks a test registers.
type registerTrial struct {
	t        *testing.T
	home     string
	exe      string
	tasks    []health.Task // there before
	fails    bool          // the script ends with an error
	switches string        // what the script was run with
	vars     map[string]string
	runs     int
}

func newRegisterTrial(t *testing.T) *registerTrial {
	t.Helper()
	r := &registerTrial{t: t, home: t.TempDir(), exe: `C:\Program Files\whitehat\whitehat.exe`}
	oL, oI, oW, oR, oOS := listTasks, installedCopy, whoami, runSchedule, thisOS
	t.Cleanup(func() { listTasks, installedCopy, whoami, runSchedule, thisOS = oL, oI, oW, oR, oOS })
	thisOS = "windows"
	for _, v := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(v, r.home)
	}
	t.Setenv("WHITEHAT_ENV", "")
	t.Setenv("WHITEHAT_MODEL", "")
	installedCopy = func() string { return r.exe }
	whoami = func() string { return `PC1\pat` }
	listTasks = func(context.Context) ([]health.Task, error) {
		if r.runs > 0 && !r.fails && !strings.Contains(r.switches, "-Remove") {
			return []health.Task{{Name: health.WatchTask, State: "Running", Program: r.exe, Arguments: `watch -popup -env "x"`, Logon: "S4U", Boot: true}}, nil
		}
		return r.tasks, nil
	}
	runSchedule = func(_ context.Context, _ io.Writer, switches string, env ...string) error {
		r.runs++
		r.switches, r.vars = switches, map[string]string{}
		for _, e := range env {
			k, v, _ := strings.Cut(e, "=")
			r.vars[k] = v
		}
		if r.fails {
			return errors.New("exit status 1")
		}
		return nil
	}
	return r
}

func (r *registerTrial) register(env, model, asker string) (string, error) {
	r.t.Helper()
	r.runs, r.switches, r.vars = 0, "", nil
	var out bytes.Buffer
	err := registerTasks(context.Background(), &out, env, model, asker, noon)
	return out.String(), err
}

// folder makes an environment folder for this computer.
func (r *registerTrial) folder(name string) string {
	r.t.Helper()
	env := filepath.Join(r.home, name)
	if _, err := writeStarter(env); err != nil {
		r.t.Fatal(err)
	}
	return env
}

func TestRegisterTasks(t *testing.T) {
	self := hostname.Own()
	if self == "" {
		t.Skip("this computer has no name")
	}
	r := newRegisterTrial(t)

	// Somebody new: the folder is made, and nothing has to be named.
	out, err := r.register("", "", `pc1\PAT`)
	own := filepath.Join(r.home, "whitehat")
	if err != nil || r.vars["WHITEHAT_TASKS_ENV"] != own || r.vars["WHITEHAT_TASKS_EXE"] != r.exe || r.vars["WHITEHAT_TASKS_HOST"] != self || blankCharter(own) {
		t.Fatalf("%v, %v", err, r.vars)
	}
	for _, s := range []string{"-AutoRemediate", "-Watch", "-Agent"} {
		if !strings.Contains(r.switches, s) {
			t.Errorf("without %s: %s", s, r.switches)
		}
	}
	if strings.Contains(r.switches, "-Model") || !strings.Contains(out, "whitehat now starts with this computer") || !strings.Contains(out, "tasks -remove") {
		t.Errorf("%s\n%s", r.switches, out)
	}

	// Tasks that are there keep their folder and their model.
	old := r.folder("old")
	r.tasks = []health.Task{
		{Name: health.WatchTask, State: "Ready", Program: `C:\Windows\System32\conhost.exe`, Arguments: `--headless "` + r.exe + `" watch -popup -env "` + old + `" -host ` + self},
		{Name: health.RoundTask, State: "Ready", Program: "powershell.exe", Arguments: `-Command "& '` + r.exe + `' agent -popup -env '` + old + `' -model 'mistral'"`},
	}
	if _, err := r.register("", "", ""); err != nil || r.vars["WHITEHAT_TASKS_ENV"] != old || r.vars["WHITEHAT_TASKS_MODEL"] != "mistral" {
		t.Errorf("registered again: %v, %v", err, r.vars)
	}
	// What is named now counts more; a folder that is gone does not count.
	other := r.folder("other")
	if _, err := r.register(other, "llama3.1:8b", ""); err != nil || r.vars["WHITEHAT_TASKS_ENV"] != other || r.vars["WHITEHAT_TASKS_MODEL"] != "llama3.1:8b" {
		t.Errorf("named: %v, %v", err, r.vars)
	}
	os.RemoveAll(old)
	if _, err := r.register("", "", ""); err != nil || r.vars["WHITEHAT_TASKS_ENV"] != own {
		t.Errorf("the old folder is gone: %v, %v", err, r.vars)
	}
	t.Setenv("WHITEHAT_ENV", other)
	if _, err := r.register("", "", ""); err != nil || r.vars["WHITEHAT_TASKS_ENV"] != other {
		t.Errorf("WHITEHAT_ENV: %v, %v", err, r.vars)
	}
	t.Setenv("WHITEHAT_ENV", "")
	r.tasks = nil

	// What ends before the script runs.
	none := filepath.Join(r.home, "nothing-here")
	broken := r.folder("broken")
	os.WriteFile(filepath.Join(broken, "CHARTER.md"), []byte("# not a charter\n"), 0o600)
	foreign := r.folder("foreign")
	b, _ := os.ReadFile(filepath.Join(foreign, "CHARTER.md"))
	os.WriteFile(filepath.Join(foreign, "CHARTER.md"), []byte(strings.ReplaceAll(string(b), self, "somewhere-else")), 0o600)
	for name, c := range map[string]struct{ env, model, asker, want string }{
		"another account approved":    {own, "", `PC1\sam`, `approved by PC1\pat`},
		"no charter there":            {none, "", "", "no charter in"},
		"a charter that is not valid": {broken, "", "", "cannot be used"},
		"a charter without this one":  {foreign, "", "", "does not name this computer"},
		"a model that is a command":   {own, "$(calc)", "", "is not a model's name"},
	} {
		if _, err := r.register(c.env, c.model, c.asker); err == nil || !strings.Contains(err.Error(), c.want) || r.runs != 0 {
			t.Errorf("%s: %v, %d runs", name, err, r.runs)
		}
	}
	if !blankCharter(none) {
		t.Error("a folder that was named was made")
	}
	r.fails = true
	if out, err := r.register("", "", ""); err == nil || strings.Contains(out, "now starts with") {
		t.Errorf("a script that failed was reported as done: %s", out)
	}
	r.fails, r.exe = false, ""
	if _, err := r.register("", "", ""); err == nil || !strings.Contains(err.Error(), "Run the setup program first") || r.runs != 0 {
		t.Errorf("without an installed copy: %v", err)
	}
}

// Without administrator rights the command starts itself again behind the
// Windows prompt, with what it was asked and for whom.
func TestTasksAskForAdministratorRights(t *testing.T) {
	r := newRegisterTrial(t)
	oOS, oEl, oS, oE := thisOS, elevated, elevateSelf, selfExe
	defer func() { thisOS, elevated, elevateSelf, selfExe = oOS, oEl, oS, oE }()
	var asked []string
	thisOS, elevated = "windows", func() bool { return false }
	selfExe = func() (string, error) { return r.exe, nil }
	elevateSelf = func(exe string, args []string) error { asked = args; return nil }
	env := r.folder("env")
	for _, c := range []struct{ args, want []string }{
		{[]string{"-register"}, []string{"tasks", "-register", "-pause", "-for", `PC1\pat`}},
		{[]string{"-register", "-env", env, "-model", "m"}, []string{"tasks", "-register", "-pause", "-for", `PC1\pat`, "-env", env, "-model", "m"}},
		{[]string{"-remove"}, []string{"tasks", "-remove", "-pause"}},
	} {
		asked = nil
		if err := cmdTasks(context.Background(), c.args); err != nil || !slices.Equal(asked, c.want) || r.runs != 0 {
			t.Errorf("%q: %v, %q", c.args, err, asked)
		}
	}
	if err := cmdTasks(context.Background(), []string{"-register", "-remove"}); err == nil {
		t.Error("both at once")
	}
	elevated = func() bool { return true }
	if err := cmdTasks(context.Background(), []string{"-remove"}); err != nil || r.switches != "-Remove" {
		t.Errorf("-remove: %v, %q", err, r.switches)
	}

	// On Linux and macOS it is sudo, in this terminal, and the folder and the
	// model go along; sudo itself says who asked.
	thisOS, elevated = "linux", func() bool { return false }
	oSudo := withSudo
	defer func() { withSudo = oSudo }()
	withSudo = func(exe string, args []string) error { asked = args; return nil }
	asked = nil
	if err := cmdTasks(context.Background(), []string{"-register", "-env", env}); err != nil || !slices.Equal(asked, []string{"tasks", "-register", "-for", `PC1\pat`, "-env", env}) {
		t.Errorf("on Linux: %v, %q", err, asked)
	}
}

// On Linux and macOS root sets the jobs up for the person who asked: their
// folder, made when it is not there, and their account.
func TestRegisterJobs(t *testing.T) {
	self := hostname.Own()
	if self == "" {
		t.Skip("this computer has no name")
	}
	r := newRegisterTrial(t)
	r.exe = "/opt/whitehat/whitehat"
	oEl, oF, oJ, oRm, oW := elevated, forWhom, registerJobs, removeJobs, watchWord
	defer func() { elevated, forWhom, registerJobs, removeJobs, watchWord = oEl, oF, oJ, oRm, oW }()
	thisOS, elevated, watchWord = "linux", func() bool { return true }, 0
	asked := ""
	forWhom = func(asker string) (account, error) { asked = asker; return account{"pat", r.home}, nil }
	var got startup.Plan
	var fails error
	registerJobs = func(_ context.Context, _ io.Writer, p startup.Plan) error {
		got = p
		r.runs++
		return fails
	}
	removed := false
	removeJobs = func(context.Context, io.Writer) error { removed = true; return nil }

	out, err := r.register("", "", "pat")
	own, _ := filepath.EvalSymlinks(filepath.Join(r.home, "whitehat"))
	if err != nil || got != (startup.Plan{Exe: r.exe, Env: own, Host: self, User: "pat", Home: r.home}) || blankCharter(own) || asked != "pat" {
		t.Fatalf("%v, %+v, for %q", err, got, asked)
	}
	for _, s := range []string{"whitehat now starts with this computer", "As pat:", "has not reported in yet", "tasks -remove"} {
		if !strings.Contains(out, s) {
			t.Errorf("without %q:\n%s", s, out)
		}
	}
	// Registered again, the folder and the model stay.
	old, _ := filepath.EvalSymlinks(r.folder("old"))
	r.tasks = []health.Task{
		{Name: health.WatchTask, Program: r.exe, Arguments: `watch -env "` + old + `" -host ` + self},
		{Name: health.RoundTask, Program: r.exe, Arguments: `agent -env "` + old + `" -model 'mistral'`},
	}
	if _, err := r.register("", "", ""); err != nil || got.Env != old || got.Model != "mistral" {
		t.Errorf("%v, %+v", err, got)
	}
	fails = errors.New("no")
	if out, err := r.register("", "", ""); err == nil || strings.Contains(out, "now starts") {
		t.Errorf("a failure was reported as done: %s", out)
	}
	r.exe, r.runs = "", 0
	if err := registerTasks(context.Background(), io.Discard, "", "", "", noon); err == nil || !strings.Contains(err.Error(), "install") || r.runs != 0 {
		t.Errorf("without an installed copy: %v", err)
	}
	if err := removeTasks(context.Background(), io.Discard); err != nil || !removed {
		t.Errorf("remove: %v", err)
	}
}

// A Linux without systemd is told what to put into cron.
func TestCrontab(t *testing.T) {
	got := crontab(startup.Plan{Exe: "/opt/whitehat/whitehat", Env: "/home/pat/50%", Host: "pc1"})
	if want := "  @reboot /opt/whitehat/whitehat watch -env \"/home/pat/50\\%\" -host pc1 >/dev/null 2>&1\n" +
		"  5 * * * * /opt/whitehat/whitehat remediate -apply -auto -env \"/home/pat/50\\%\" >/dev/null 2>&1\n"; got != want {
		t.Errorf("%s", got)
	}
}

// "whitehat recheck" typed without administrator rights asks for them by
// itself and hands the folders on by their whole paths; with them, started
// by the page (-pause), or for another host, it starts nothing.
func TestRecheckAsksForAdministratorRights(t *testing.T) {
	oOS, oEl, oS, oE, oT := thisOS, elevated, elevateSelf, selfExe, atTerminal
	defer func() { thisOS, elevated, elevateSelf, selfExe, atTerminal = oOS, oEl, oS, oE, oT }()
	var asked []string
	thisOS, elevated = "windows", func() bool { return false }
	selfExe = func() (string, error) { return "whitehat.exe", nil }
	elevateSelf = func(exe string, args []string) error { asked = args; return nil }
	env, data := t.TempDir(), t.TempDir()

	// Started by a task or another program, nobody is at the keyboard to
	// see a prompt: nothing is asked.
	atTerminal = func() bool { return false }
	if again, err := recheckAsAdmin(env, data, "", false); again || err != nil || asked != nil {
		t.Fatalf("without a keyboard: again=%v err=%v asked=%q", again, err, asked)
	}
	atTerminal = func() bool { return true }

	again, err := recheckAsAdmin(env, data, "", false)
	if !again || err != nil || !slices.Equal(asked, []string{"recheck", "-env", env, "-pause", "-data", data}) {
		t.Fatalf("again=%v err=%v asked=%q", again, err, asked)
	}
	for name, c := range map[string]struct {
		other  string
		paused bool
	}{"another host": {"server1", false}, "started by the page": {"", true}} {
		asked = nil
		if again, err := recheckAsAdmin(env, data, c.other, c.paused); again || err != nil || asked != nil {
			t.Errorf("%s: again=%v err=%v asked=%q", name, again, err, asked)
		}
	}
	elevated = func() bool { return true }
	if again, _ := recheckAsAdmin(env, data, "", false); again {
		t.Error("asked again with administrator rights")
	}
	elevated = func() bool { return false }
	elevateSelf = func(string, []string) error { return errors.New("no desktop") }
	if again, err := recheckAsAdmin(env, data, "", false); !again || err == nil || !strings.Contains(err.Error(), "Check this computer") {
		t.Errorf("a failed start: again=%v err=%v", again, err)
	}
}

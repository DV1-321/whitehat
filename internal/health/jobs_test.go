package health

import (
	"strings"
	"testing"

	"whitehat/internal/startup"
)

// The jobs of Linux and macOS are judged as the tasks of Windows are.
func TestJobsOfLinuxAndMacOS(t *testing.T) {
	const exe, env = "/opt/whitehat/whitehat", "/home/pat/whitehat"
	plan := startup.Plan{Exe: exe, Env: env, Host: "pc1", Model: "mistral", User: "pat", Home: "/home/pat"}
	var jobs []startup.Task
	for _, j := range plan.Jobs() {
		x := startup.Task{Name: j.Name, State: "Ready", Program: exe, Arguments: startup.Line(j.Args), Boot: true}
		if !j.Root {
			x.User = "pat"
		}
		jobs = append(jobs, x)
	}
	there := func(string) bool { return true }
	tasks := fromJobs(jobs)
	for _, x := range tasks {
		if x.Exe() != exe || !x.Own(exe, env) || x.Own(exe, "/home/Pat/whitehat") {
			t.Errorf("%+v", x)
		}
		if high := x.Level == "Highest"; high != (x.Name == WatchTask || x.Name == AloneTask) || high != (x.User == "root") {
			t.Errorf("%s runs as %s, %s", x.Name, x.User, x.Level)
		}
		if why := Startable(x, exe, env, nil); why != "" {
			t.Errorf("%s: %s", x.Name, why)
		}
	}
	if p := Judge(tasks, exe, nil, there); len(p) != 0 {
		t.Errorf("%+v", p)
	}
	if e, m, h := Set(tasks, exe); e != env || m != "mistral" || h != "pc1" {
		t.Errorf("%q %q %q", e, m, h)
	}
	if there, from := WatchFromStart(tasks); !there || !from {
		t.Error("the watch does not start with the computer")
	}

	// What is wrong with them, in words; a Mac does not say when a job ran.
	for i := range jobs {
		switch jobs[i].Name {
		case startup.Watch:
			jobs[i].Program = "/home/pat/whitehat"
		case startup.Alone:
			jobs[i].Result, jobs[i].Runs = 1, 3
		case startup.Round:
			jobs[i].Result, jobs[i].Ended, jobs[i].Last = -1, "timeout", "2026-12-17T10:20:00Z"
		case startup.News:
			jobs[i].State = "Disabled"
		case startup.Daily:
			jobs[i].Result = 1 // it has not run
		}
	}
	var said []string
	for _, p := range Judge(fromJobs(jobs), exe, nil, there) {
		said = append(said, p.Text())
	}
	all := strings.Join(said, "\n")
	for _, want := range []string{
		`"whitehat live watch" starts another copy of whitehat than the installed one: /home/pat/whitehat`,
		`"whitehat auto remediation" ended with an error: its last run ended with code 1`,
		`"whitehat agent round" ended with an error: its last run, at 2026-12-17T10:20:00Z, ended early (timeout)`,
		`"whitehat threat news" is disabled`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("without %q:\n%s", want, all)
		}
	}
	if len(said) != 4 {
		t.Errorf("%d:\n%s", len(said), all)
	}
	if fix := fixFor("linux"); strings.Contains(fix, "Windows") || !strings.Contains(fix, "sudo "+exe+" tasks -register") {
		t.Error(fix)
	}
	if !strings.Contains(fixFor("windows"), "Windows asks once") {
		t.Error(fixFor("windows"))
	}
}

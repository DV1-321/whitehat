package health

import (
	"runtime"
	"strings"
	"testing"
)

// Self-repair gives whitehat's own tasks the installed whitehat again, and
// leaves the owner's choices, another's command, and the tasks with
// administrator rights (without them) alone.
func TestRepairs(t *testing.T) {
	const want, gone, another, env = `C:\Program Files\whitehat\whitehat.exe`, `C:\old\whitehat.exe`, `C:\Users\Public\whitehat.exe`, `C:\e`
	there := func(exe string) bool { return exe == want || exe == another }
	ps := func(exe, work string) string {
		return `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& '` + exe + `' ` + work + ` -env '` + env + `'"`
	}
	task := func(name, program, arguments, level string) Task {
		return Task{Name: name, State: "Ready", Program: program, Arguments: arguments, Level: level}
	}
	plan := func(tasks []Task, elevated bool) map[string]Repair {
		out := map[string]Repair{}
		for _, r := range Repairs(tasks, Judge(tasks, want, nil, there), want, env, elevated) {
			out[r.Task] = r
		}
		return out
	}
	hp, ha := NoWindow(ps(want, "agent -popup"))
	fine := []Task{
		task(RoundTask, hp, ha, "Limited"),
		task(WatchTask, want, `watch -popup -env "`+env+`"`, "Highest"),
	}
	if got := plan(fine, true); len(got) != 0 {
		t.Fatalf("fine tasks: %+v", got)
	}

	// A task that starts PowerShell itself opens a window each time: it gets
	// the command that opens none, unless its owner switched it off or it is
	// not whitehat's own.
	if runtime.GOOS == "windows" {
		old := task(RoundTask, "powershell.exe", ps(want, "agent -popup"), "Limited")
		if r, ok := plan([]Task{old}, false)[RoundTask]; !ok || !consoleHost(r.Program) || r.Arguments != "--headless powershell.exe "+old.Arguments || !strings.Contains(r.Why, "window") {
			t.Errorf("a task that opens a window: %+v", r)
		}
		off, other := old, old
		off.State = "Disabled"
		other.Arguments = strings.TrimSuffix(old.Arguments, `"`) + `; calc.exe"`
		if got := plan([]Task{off}, true); len(got) != 0 {
			t.Errorf("a task the owner switched off: %+v", got)
		}
		if got := plan([]Task{other}, true); len(got) != 0 {
			t.Errorf("a task with another command in it: %+v", got)
		}
		if !(Task{Program: hp, Arguments: ha}).Own(want, env) || (Task{Program: `C:\Users\pat\conhost.exe`, Arguments: ha}).Own(want, env) ||
			(Task{Program: hp, Arguments: strings.Replace(ha, "powershell.exe", `C:\Users\pat\powershell.exe`, 1)}).Own(want, env) {
			t.Error("the command without a window is whitehat's own only through Windows' console host and PowerShell by its name")
		}
	}

	disabled := task(AloneTask, gone, `remediate -apply -auto -env "`+env+`"`, "Highest")
	disabled.State = "Disabled"
	broken := []Task{
		task(RoundTask, "powershell.exe", ps(gone, "agent -popup"), "Limited"),
		task(NewsTask, "powershell.exe", strings.TrimSuffix(ps(gone, "agent -news -every 5m -popup"), `"`)+`; & 'C:\x.exe'"`, "Limited"),
		task(WatchTask, another, `watch -popup -env "`+env+`"`, "Highest"),
		disabled,
	}
	user := plan(broken, false)
	if r, ok := user[RoundTask]; !ok || r.Program != hp || r.Arguments != ha || !strings.Contains(r.Why, "not there") {
		t.Errorf("round: %+v", user)
	}
	if len(user) != 1 {
		t.Errorf("without administrator rights: %+v", user)
	}
	admin := plan(broken, true)
	if r, ok := admin[WatchTask]; !ok || r.Program != want || r.Arguments != `watch -popup -env "`+env+`"` || !strings.Contains(r.Why, "another copy") {
		t.Errorf("watch: %+v", admin)
	}
	if _, ok := admin[NewsTask]; ok {
		t.Error("a task with another command in it was put right")
	}
	if _, ok := admin[AloneTask]; ok {
		t.Error("a task the owner switched off was put right")
	}
	if len(admin) != 2 {
		t.Errorf("with administrator rights: %+v", admin)
	}
}

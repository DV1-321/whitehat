package health

import (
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
	fine := []Task{
		task(RoundTask, "powershell.exe", ps(want, "agent -popup"), "Limited"),
		task(WatchTask, want, `watch -popup -env "`+env+`"`, "Highest"),
	}
	if got := plan(fine, true); len(got) != 0 {
		t.Fatalf("fine tasks: %+v", got)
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
	if r, ok := user[RoundTask]; !ok || r.Program != "powershell.exe" || r.Arguments != ps(want, "agent -popup") || !strings.Contains(r.Why, "not there") {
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

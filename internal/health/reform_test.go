package health

import "testing"

func TestReform(t *testing.T) {
	const want, env = `C:\Program Files\whitehat\whitehat.exe`, `C:\envs\home`
	const old = `C:\old\whitehat.exe`
	ps := `-NoProfile -NonInteractive -WindowStyle Hidden -Command "`
	// On Windows a task of the person's session starts PowerShell through the
	// console host, so that no window opens; elsewhere by its name, as before.
	hp, hidden := NoWindow("")
	cases := []struct {
		name    string
		task    Task
		program string
		args    string
		ok      bool
	}{
		{"round on another copy", Task{Name: RoundTask, Level: "Limited", Program: "powershell.exe",
			Arguments: ps + `& '` + old + `' agent -popup -env '` + env + `' -model 'mistral'"`},
			hp, hidden + ps + `& '` + want + `' agent -popup -env '` + env + `' -model 'mistral'"`, true},
		{"round without a window, on another copy", Task{Name: RoundTask, Level: "Limited", Program: `C:\Windows\System32\conhost.exe`,
			Arguments: "--headless powershell.exe " + ps + `& '` + old + `' agent -popup -env '` + env + `'"`},
			hp, hidden + ps + `& '` + want + `' agent -popup -env '` + env + `'"`, true},
		{"daily report, two commands", Task{Name: "whitehat daily report", Level: "Limited", Program: "powershell.exe",
			Arguments: ps + `& '` + old + `' assess -popup -env '` + env + `' -pdf; & '` + old + `' report -period daily -env '` + env + `' -pdf"`},
			hp, hidden + ps + `& '` + want + `' assess -popup -env '` + env + `' -pdf; & '` + want + `' report -period daily -env '` + env + `' -pdf"`, true},
		{"acting alone, direct", Task{Name: AloneTask, Level: "Highest", Program: old,
			Arguments: `remediate -apply -auto -env "` + env + `"`},
			want, `remediate -apply -auto -env "` + env + `"`, true},
		{"acting alone through PowerShell", Task{Name: AloneTask, Level: "Highest", Program: "powershell.exe",
			Arguments: ps + `& '` + want + `' remediate -apply -auto -env '` + env + `'"`},
			want, `remediate -apply -auto -env "` + env + `"`, true},
		{"watch through the console host", Task{Name: WatchTask, Level: "Highest", Program: `C:\Windows\System32\conhost.exe`,
			Arguments: `--headless "` + old + `" watch -popup -env "` + env + `" -host box`},
			`C:\Windows\System32\conhost.exe`, `--headless "` + want + `" watch -popup -env "` + env + `" -host box`, true},
		{"watch that starts with the computer", Task{Name: WatchTask, Level: "Highest", Program: old,
			Arguments: `watch -popup -env "` + env + `" -host box`},
			want, `watch -popup -env "` + env + `" -host box`, true},
		// Not whitehat's own command: left for the owner.
		{"something added", Task{Name: RoundTask, Level: "Limited", Program: "powershell.exe",
			Arguments: ps + `& '` + old + `' agent -popup -env '` + env + `'; calc.exe"`}, "", "", false},
		{"another folder", Task{Name: AloneTask, Level: "Highest", Program: old,
			Arguments: `remediate -apply -auto -env "C:\other"`}, "", "", false},
		{"another folder through PowerShell", Task{Name: AloneTask, Level: "Highest", Program: "powershell.exe",
			Arguments: ps + `& '` + old + `' remediate -apply -auto -env 'C:\other'"`}, "", "", false},
		{"a task of another name through PowerShell", Task{Name: "whitehat extra", Level: "Highest", Program: "powershell.exe",
			Arguments: ps + `& '` + old + `' remediate -apply -auto -env '` + env + `'"`}, "", "", false},
		{"other work", Task{Name: AloneTask, Level: "Highest", Program: old,
			Arguments: `fix -all -env "` + env + `"`}, "", "", false},
	}
	for _, c := range cases {
		p, a, ok := c.task.Reform(want, env)
		if ok != c.ok || p != c.program || a != c.args {
			t.Errorf("%s: got %q %q %v, want %q %q %v", c.name, p, a, ok, c.program, c.args, c.ok)
		}
	}
	if _, _, ok := cases[0].task.Reform(`C:\it's\whitehat.exe`, env); ok {
		t.Error("a path with a quote was put into a task")
	}
}

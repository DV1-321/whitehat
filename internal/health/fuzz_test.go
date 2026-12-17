package health

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The command a task gets when whitehat registers it again is one of
// whitehat's own, for this program and this folder, whatever the task had.
func FuzzTask(f *testing.F) {
	const want, env = `C:\Program Files\whitehat\whitehat.exe`, `C:\env`
	f.Add("powershell.exe", `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& 'C:\old\whitehat.exe' agent -popup -env 'C:\env'"`, RoundTask, "Limited")
	f.Add("powershell.exe", `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& 'C:\old\whitehat.exe' remediate -apply -auto -env 'C:\env'; calc"`, AloneTask, "Highest")
	f.Add(`C:\Windows\System32\conhost.exe`, `--headless "C:\old\whitehat.exe" watch -popup -env "C:\env" -host pc1`, WatchTask, "Highest")
	f.Add(`C:\old\whitehat.exe`, `remediate -apply -auto -env "C:\env"`, AloneTask, "Highest")
	f.Fuzz(func(t *testing.T, program, arguments, name, level string) {
		task := Task{Name: name, Program: program, Arguments: arguments, Level: level, State: "Ready"}
		Judge([]Task{task}, want, nil, func(string) bool { return true })
		p, a, ok := task.Reform(want, env)
		if !ok {
			if p != "" || a != "" {
				t.Fatal("a command came with no")
			}
			return
		}
		made := Task{Name: name, Program: p, Arguments: a, Level: level}
		if !made.Own(want, env) || !strings.Contains(strings.ToLower(p+" "+a), strings.ToLower(want)) {
			t.Fatalf("made %q %q of %q %q", p, a, program, arguments)
		}
		// Nothing but whitehat is started.
		if n := strings.Count(a, ";"); strings.ContainsAny(a, "|\r\n`$<>") && !strings.Contains(a, "(Get-Date).Day") || n > strings.Count(a, "; & '"+want+"' ") {
			t.Fatalf("made %q of %q", a, arguments)
		}
	})
}

// The list Windows gives, and what another computer says about its own tasks.
func FuzzList(f *testing.F) {
	f.Add([]byte(`[{"name":"whitehat agent round","state":"Ready","program":"x","arguments":"","result":1,"last":"2026-01-01T00:00:00Z"}]`))
	f.Add([]byte(`[{"kind":"version","value":"0.3.1"},{"kind":"problem","task":"whitehat live watch","code":"failed","detail":"x"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if tasks, err := parseTasks(string(b)); err == nil {
			for _, p := range Judge(tasks, `C:\w\whitehat.exe`, nil, nil) {
				p.Text()
			}
		}
		var rows []map[string]string
		if json.Unmarshal(b, &rows) == nil {
			for _, l := range Remote(rows, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
				if strings.ContainsAny(l, "\r\n") {
					t.Fatalf("a line of another computer holds a line break: %q", l)
				}
			}
		}
	})
}

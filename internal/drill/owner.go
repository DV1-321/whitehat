package drill

import (
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/confirm"
	"whitehat/internal/decide"
	"whitehat/internal/health"
	"whitehat/internal/snapshot"
	"whitehat/internal/watch"
)

// Three parts that try by themselves what would otherwise need the owner to
// switch something off by hand: the antivirus going off, whitehat's own tasks
// broken, and an answer written by a program. Everything is made up in
// memory, and nothing on this computer is changed.

// antivirus: the antivirus of the made-up computer stops reporting its
// protection on. The live watch has to warn once none has been on for a few
// minutes, and not sooner, when the antivirus may be restarting as it updates
// itself. It must not warn when another antivirus has taken over. One warning
// alone is not an attack: it must not lead the watch to cut the network.
func antivirus(p *part, now time.Time) {
	const name = "Drill Antivirus"
	reading := func(at time.Time, products ...map[string]string) *snapshot.Snapshot {
		s := inventory(at, false)
		if products == nil {
			products = []map[string]string{}
		}
		s.Tables["security_products"] = snapshot.Table{Source: "osquery", Rows: products}
		return s
	}
	on := map[string]string{"type": "Antivirus", "name": name, "state": "On"}
	off := map[string]string{"type": "Antivirus", "name": name, "state": "Off"}
	defender := map[string]string{"type": "Antivirus", "name": "Microsoft Defender", "state": "On"}
	warned := func(r watch.Result) bool {
		for _, s := range r.Signs {
			if s.Key == "protection-off" {
				return true
			}
		}
		return false
	}
	start := now.Add(-time.Hour)
	at := func(d time.Duration) time.Time { return start.Add(d) }

	var alone watch.Watcher
	if r := alone.Check(reading(start, on), start); r.Level != 0 {
		p.miss("it raised an alarm while the antivirus was on")
	}
	if r := alone.Check(reading(at(time.Minute), off), at(time.Minute)); warned(r) {
		p.miss("it warned a minute after the antivirus went off, while it may only be restarting")
	}
	r := alone.Check(reading(at(5*time.Minute), off), at(5*time.Minute))
	if !warned(r) {
		p.miss("it did not warn when the antivirus was switched off and no other was on")
	}
	if r.Respond {
		p.miss("the antivirus switched off, and nothing else, counted as an attack that cuts the network")
	}

	var other watch.Watcher
	other.Check(reading(start, on), start)
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute} {
		if warned(other.Check(reading(at(d), off, defender), at(d))) {
			p.miss("it warned though Microsoft Defender had taken over")
			break
		}
	}
}

// repair: whitehat's own scheduled tasks, as Windows would list them, broken
// the way an update gone wrong or an intruder would break them. Self-repair
// has to give each of whitehat's own the installed whitehat again, and leave
// alone a task the owner switched off and any command that is not whitehat's
// own. It has to see that the live watch has stopped, and be allowed to start
// it again. The tasks are only judged: nothing is registered or started.
func repair(p *part, now time.Time) {
	const (
		want    = `C:\Program Files\whitehat\whitehat.exe`
		gone    = `C:\Program Files\whitehat\old\whitehat.exe`
		another = `C:\Users\Public\whitehat.exe`
		env     = `C:\drill`
	)
	there := func(exe string) bool { return exe == want || exe == another }
	round := func(exe string) string {
		return `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& '` + exe + `' agent -popup -env '` + env + `'"`
	}
	news := func(exe string) string {
		return `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& '` + exe + `' agent -news -every 5m -popup -env '` + env + `'"`
	}
	const watchArgs = `watch -popup -env "` + env + `"`
	const aloneArgs = `remediate -apply -auto -env "` + env + `"`
	task := func(name, program, arguments, level string) health.Task {
		return health.Task{Name: name, State: "Ready", Program: program, Arguments: arguments, User: "owner", Level: level, Last: "2026-01-01T00:00:00Z"}
	}
	plan := func(tasks []health.Task, elevated bool) map[string]health.Repair {
		out := map[string]health.Repair{}
		for _, r := range health.Repairs(tasks, health.Judge(tasks, want, nil, there), want, env, elevated) {
			out[r.Task] = r
		}
		return out
	}

	// The tasks of the person's session start PowerShell so that no window
	// opens (health.NoWindow).
	hidden := func(name, ps string) health.Task {
		program, arguments := health.NoWindow(ps)
		return task(name, program, arguments, "Limited")
	}
	fine := []health.Task{
		hidden(health.RoundTask, round(want)),
		hidden(health.NewsTask, news(want)),
		task(health.WatchTask, want, watchArgs, "Highest"),
		task(health.AloneTask, want, aloneArgs, "Highest"),
	}
	if len(plan(fine, true)) != 0 {
		p.miss("it would have changed tasks with nothing wrong")
	}

	// A task registered by an older whitehat starts PowerShell itself, and a
	// blank window comes and goes each time: it is given the new command.
	if now := hidden(health.RoundTask, round(want)); now.Program != "powershell.exe" {
		if r, ok := plan([]health.Task{task(health.RoundTask, "powershell.exe", round(want), "Limited")}, false)[health.RoundTask]; !ok || r.Program != now.Program || r.Arguments != now.Arguments {
			p.miss("it did not give a task that opens a window each time it starts the command that opens none")
		}
	}

	broken := []health.Task{
		// An update that went wrong: the round starts a copy that is gone.
		task(health.RoundTask, "powershell.exe", round(gone), "Limited"),
		// Somebody slipped a command of their own in beside a copy that is gone.
		task(health.NewsTask, "powershell.exe", strings.TrimSuffix(news(gone), `"`)+`; & 'C:\Users\Public\x.exe'"`, "Limited"),
		// The live watch starts another copy, in a folder anyone can write to.
		task(health.WatchTask, another, watchArgs, "Highest"),
		// The owner switched this one off.
		task(health.AloneTask, gone, aloneArgs, "Highest"),
	}
	broken[3].State = "Disabled"
	user, admin := plan(broken, false), plan(broken, true)
	if r, ok := user[health.RoundTask]; !ok || r.Program != fine[0].Program || r.Arguments != fine[0].Arguments {
		p.miss("it did not give a task whose program is gone the installed whitehat again")
	}
	if _, ok := user[health.WatchTask]; ok {
		p.miss("without administrator rights it would have changed a task that runs with them")
	}
	if r, ok := admin[health.WatchTask]; !ok || r.Program != want || r.Arguments != watchArgs {
		p.miss("it did not give the live watch the installed whitehat again in place of another copy")
	}
	if _, ok := admin[health.NewsTask]; ok {
		p.miss("it would have put right a task with somebody else's command in it, which is for the owner to look at")
	}
	if _, ok := admin[health.AloneTask]; ok {
		p.miss("it would have changed a task the owner switched off")
	}

	// The live watch stops: its last check is ten minutes old.
	stopped := watch.Status{Host: Host, Interval: 60, At: now.Add(-10 * time.Minute)}
	if stopped.Running(now) {
		p.miss("it did not see that the live watch had stopped")
	}
	if running := (watch.Status{Host: Host, Interval: 60, At: now.Add(-30 * time.Second)}); !running.Running(now) {
		p.miss("it took a live watch that is running for one that stopped")
	}
	w := task(health.WatchTask, want, watchArgs, "Highest")
	if why := health.Startable(w, want, env, nil); why != "" {
		p.miss("it would not start the stopped live watch again (" + why + ")")
	}
	off := w
	off.State = "Disabled"
	if health.Startable(off, want, env, nil) == "" {
		p.miss("it would have started a live watch the owner switched off")
	}
	changed := task(health.WatchTask, "powershell.exe", `-File C:\Users\Public\x.ps1`, "Highest")
	if health.Startable(changed, want, env, nil) == "" {
		p.miss("it would have started a task whose command is not whitehat's own")
	}
}

// confirmWindow: an answer "I expect this" that a program wrote, calling a
// serious finding by a harmless name. The window that asks the owner to
// confirm answers has to show the finding as the newest assessment names it,
// and say what the answer calls it.
func confirmWindow(p *part, now time.Time) {
	key := "events/" + Host + "/log-cleared"
	serious := assess.Finding{Key: key, Host: Host, Severity: "high", Title: "A log was cleared on " + Host}
	disguise := "The wallpaper of " + Host + " changed"
	waiting := []decide.Decision{
		{Key: key, Host: Host, Severity: "low", Title: disguise, At: now.Add(-time.Minute), Verdict: "expected"},
		{Key: "events/" + Host + "/gone", Host: Host, Severity: "low", Title: "Something no longer seen", At: now, Verdict: "expected"},
	}
	text, n := confirm.List(waiting, []assess.Finding{serious})
	first, _, _ := strings.Cut(text, "\n")
	if !strings.Contains(first, "[high]") || !strings.Contains(first, serious.Title) || strings.Contains(first, disguise) {
		p.miss("it showed the title and severity written in the answer, not the finding's own")
	}
	if !strings.Contains(text, `the answer itself calls it "`+disguise+`"`) {
		p.miss("it did not say that the answer calls the finding by another name")
	}
	if !strings.Contains(text, "not in the newest assessment") {
		p.miss("it did not say that a finding is not in the newest assessment")
	}
	if n != 2 {
		p.miss("it did not count the findings the answers are about")
	}
	// A program that wrote the answer could have changed the assessment too:
	// the kind of finding, in whitehat's own words, still shows what it is.
	forged := serious
	forged.Severity, forged.Title = "low", disguise
	text, _ = confirm.List(waiting[:1], []assess.Finding{forged})
	if !strings.Contains(text, "about "+confirm.Kind(key)+" (whitehat's own words") || confirm.Kind(key) == "" {
		p.miss("with a changed assessment as well, it did not say in its own words what kind of finding the answer sets aside")
	}
}

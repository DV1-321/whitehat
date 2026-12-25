package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

func control(t *testing.T, id string) Control {
	t.Helper()
	for _, c := range Controls {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no control %q", id)
	return Control{}
}

// The three updaters are added by the owner by name, install what makers
// publish, may leave some for a person, run at most once a day alone, and
// get the time an install takes.
func TestUpdatersAreUpdaters(t *testing.T) {
	for _, id := range []string{"choco-updates", "maker-updates"} {
		c := control(t, id)
		if !c.Also || c.Safe || c.Manual || !c.Repeats || !c.Partial || c.Every != 24*time.Hour || c.Minutes <= 3 || c.Undo != "" || c.OS != "" {
			t.Errorf("%s: %+v", id, c)
		}
		// Each sets Continue first: under Stop, a tool's progress on its
		// error stream would end the command.
		for _, cmd := range []string{c.Check, c.Fix} {
			if !strings.HasPrefix(cmd, "$ErrorActionPreference = 'Continue'; ") {
				t.Errorf("%s does not start with Continue: %.60s", id, cmd)
			}
		}
	}
	// What each updater runs is found where only administrators can write,
	// not by a search of the path or the account's own variables.
	choco, maker := control(t, "choco-updates"), control(t, "maker-updates")
	for _, want := range []string{`HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "--ignore-pinned", "upgrade all -y", "--except=",
		// The folder is read before Chocolatey runs: only the system,
		// administrators and TrustedInstaller may change it.
		"0x500D0046", "'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'", "GetOwner($sid)", "'helpers'", "'config\\chocolatey.config'", "'lib'",
		// A source it could not reach is no "ok": Chocolatey exits 0 then.
		"unable to (connect to|load the service index for) source",
		// Over SSH, what is installed is read from the folder, not from
		// "choco list", which before Chocolatey 2 lists the whole feed.
		`Join-Path $cr ('lib\' + $_)`} {
		if !strings.Contains(choco.Check+choco.Fix, want) {
			t.Errorf("choco-updates lacks %q", want)
		}
	}
	for _, cmd := range []string{choco.Check, choco.Fix} {
		if !strings.Contains(cmd, "elseif ($cw.Count) {") || strings.Index(cmd, "$cw.Count") > strings.Index(cmd+"& $c", "& $c") {
			t.Errorf("choco-updates runs Chocolatey before it has read who may change its folder: %.80s", cmd)
		}
	}
	// choco.exe takes its folder from ChocolateyInstall: it is set to the
	// machine's, and read nowhere else.
	if strings.Count(choco.Check, "$env:ChocolateyInstall") != 1 || !strings.Contains(choco.Check, "$env:ChocolateyInstall = $cr;") || strings.Index(choco.Check, "$env:ChocolateyInstall") > strings.Index(choco.Check, "& $c") {
		t.Error("choco-updates leaves Chocolatey's folder to the account's environment")
	}
	// Tailscale's and Docker's settings in the account's environment are taken
	// out before either runs.
	for _, cmd := range []string{maker.Check, maker.Fix} {
		i := strings.Index(cmd, "$_.Name -like 'TS_*' -or $_.Name -like 'DOCKER_*'")
		for _, run := range []string{"MakerAsk $ts", "MakerAsk $dd", "& $ts", "& $dd"} {
			if j := strings.Index(cmd, run); i < 0 || (j >= 0 && j < i) {
				t.Errorf("maker-updates runs %q with the account's TS_ and DOCKER_ settings: %.80s", run, cmd)
			}
		}
		if !strings.Contains(cmd, "MakerAsk $ts 'update --dry-run' 40") || !strings.Contains(cmd, "MakerAsk $dd 'desktop update --check-only' 40") {
			t.Errorf("maker-updates asks an updater without a time limit of its own: %.80s", cmd)
		}
	}
	// Asking is never left to wait without end: neither updater is asked
	// with a plain call, and one that hangs is named and the rest still read.
	for _, not := range []string{"& $ts update --dry-run", "Start-Job", "GetTempFileName"} {
		if strings.Contains(maker.Check, not) {
			t.Errorf("maker-updates' check uses %q", not)
		}
	}
	if strings.Contains(maker.Check, "& $dd") || strings.Contains(maker.Check, "& $ts") {
		t.Error("maker-updates' check runs an updater without a time limit of its own")
	}
	for _, want := range []string{"'Tailscale (it did not answer within 40 seconds)'", "'Docker Desktop (it did not answer within 40 seconds)'", "$p.WaitForExit($sec * 1000)", "$p.Kill()",
		// Google's updater takes what is left of the check's time.
		"$lookEnd = (Get-Date).AddSeconds(160)", "if ($lookEnd -and $end -gt $lookEnd) { $end = $lookEnd }"} {
		if !strings.Contains(maker.Check, want) {
			t.Errorf("maker-updates' check lacks %q", want)
		}
	}
	// scoop and npm live in the account's own folder: whitehat runs them only
	// as that account. Each fix asks first whether it has administrator rights
	// and refuses them before it runs either; scoop's check runs nothing of
	// scoop's, npm's check refuses them too.
	for _, id := range []string{"scoop-updates", "npm-updates"} {
		c := control(t, id)
		if !c.Also || !c.You || c.Safe || c.Manual || !c.Partial || !c.Repeats || c.Every != 24*time.Hour || c.Undo != "" || c.OS != "" || !c.MayAlone([]string{id}) || c.MayAlone(nil) {
			t.Errorf("%s: %+v", id, c)
		}
		adm := strings.Index(c.Fix, "if ($adm) { 'stuck:' + "+youSaid)
		if !strings.HasPrefix(c.Fix, isAdmin) || adm < 0 {
			t.Errorf("%s does not refuse administrator rights", id)
		}
		for _, run := range []string{"& $s ", "& $n "} {
			if i := strings.Index(c.Fix, run); i >= 0 && i < adm {
				t.Errorf("%s runs %q before it refuses administrator rights", id, run)
			}
		}
	}
	sc, np := control(t, "scoop-updates"), control(t, "npm-updates")
	if strings.Contains(sc.Check, "& $s") || !strings.Contains(sc.Fix, "& $s update '*'") || strings.Count(sc.Fix, "Set-ExecutionPolicy") != 1 || !strings.Contains(sc.Fix, "scoop asks for RemoteSigned: Set-ExecutionPolicy RemoteSigned -Scope CurrentUser'") {
		t.Errorf("scoop-updates: %s", sc.Fix)
	}
	if i, j := strings.Index(np.Check, "if ($adm)"), strings.Index(np.Check, "& $n "); !strings.HasPrefix(np.Check, isAdmin) || i < 0 || j < i {
		t.Errorf("npm-updates runs npm before it refuses administrator rights: %.120s", np.Check)
	}
	// npm installs exact versions it was told of, within the major version
	// each program has, and never "npm update -g" (which takes the latest).
	for _, want := range []string{"install -g ($p.n + '@' + $p.to)", "Newer $to $q.cu", "Newer $lt $cu", "'.x'", "--no-fund --no-audit"} {
		if !strings.Contains(np.Fix, want) {
			t.Errorf("npm-updates lacks %q", want)
		}
	}
	if strings.Contains(np.Fix, "& $n update") || strings.Count(np.Fix, "& $n install") != 1 {
		t.Error("npm-updates may take a new major version")
	}
	for _, not := range []string{"CommonApplicationData", "& $c list"} {
		if strings.Contains(choco.Check+choco.Fix, not) {
			t.Errorf("choco-updates uses %q", not)
		}
	}
	// scoop's files as scoop writes them now, and as it wrote them before.
	for _, want := range []string{"'scoop-manifest.json'", "'scoop-install.json'", "'manifest.json'", "'install.json'"} {
		if !strings.Contains(control(t, "scoop-updates").Check, want) {
			t.Errorf("scoop-updates does not read %s", want)
		}
	}
	// The makers' check is "ok" when what answered has nothing newer, and the
	// fix says "down:" when a program it restarted does not run again.
	for _, want := range []string{"elseif ($ans.Count) { 'ok' }", "Get-Service -Name Tailscale", "'down:'", "$tv -eq $tsTo"} {
		if !strings.Contains(maker.Check+maker.Fix, want) {
			t.Errorf("maker-updates lacks %q", want)
		}
	}
	for _, want := range []string{"GetFolderPath('ProgramFiles')", `Tailscale\tailscale.exe`, `Docker\cli-plugins\docker-desktop.exe`, "update --dry-run", "update --check-only", "update --yes", "desktop update --quiet"} {
		if !strings.Contains(maker.Check+maker.Fix, want) {
			t.Errorf("maker-updates lacks %q", want)
		}
	}
	if strings.Contains(maker.Check+maker.Fix, ".docker") || strings.Contains(maker.Check, "--yes") || strings.Contains(maker.Check, "--quiet") {
		t.Error("maker-updates uses the account's Docker plugins, or its check installs")
	}
	// Google Chrome: Google's updater is asked by the class's number, not by a
	// name, never while the account registers that number itself, and only
	// when the computer hands the class to Google's updater service. The
	// check only asks; the fix installs.
	for _, want := range []string{"GetTypeFromCLSID($gc)", `HKCU:\Software\Classes\CLSID\$gc`, `HKCU:\Software\Classes\WOW6432Node\CLSID\$gc`, `HKCU:\Software\Classes\AppID\$gc`,
		"'^GoogleUpdaterService[0-9.]+$'", "'{8A69D345-D564-463C-AFF1-A69D9E530F96}'", `Google\Chrome\Application\chrome.exe`, "GoogleAsk $false"} {
		if !strings.Contains(maker.Check, want) {
			t.Errorf("maker-updates' check lacks %q", want)
		}
	}
	if strings.Contains(maker.Check, "GoogleAsk $true") || !strings.Contains(maker.Fix, "GoogleAsk $true") || strings.Contains(maker.Check+maker.Fix, "-ComObject") {
		t.Error("maker-updates' check installs Chrome, its fix does not, or a class is made by name")
	}
	// Over SSH, what the connection may run on is left, and the result says so.
	if !strings.Contains(maker.Fix, "$env:SSH_CONNECTION") || !strings.Contains(maker.Fix, "'left:'") || !strings.Contains(choco.Fix, "$env:SSH_CONNECTION") {
		t.Error("an updater does not leave the carrier of an SSH session")
	}
}

// One run alone gives the long updates the time a scheduled task has: the
// one tried longest ago goes first, and one that would not end within the
// hour waits for the next run.
func TestAloneBudget(t *testing.T) {
	ids := []string{"windows-updates", "program-updates", "choco-updates", "maker-updates"}
	cs := map[string]Control{}
	for _, id := range ids {
		cs[id] = control(t, id)
		if !cs[id].here() {
			t.Skip("the catalogue of this system has no Windows updaters")
		}
	}
	start := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	clock := start
	var fixed []string
	run := func(_ context.Context, command, _ string) (string, error) {
		for id, c := range cs {
			switch command {
			case c.Check:
				return "bad:3 out of date", nil
			case c.Fix:
				fixed = append(fixed, id)
				clock = clock.Add(20 * time.Minute) // every install takes 20 minutes
				return "", nil
			}
		}
		return "ok", nil
	}
	dir := t.TempDir()
	appendLog(dir, logEntry{At: start.Add(-48 * time.Hour), ID: "program-updates", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
	hour := func(n int) []string {
		fixed, clock = nil, start.Add(time.Duration(n)*time.Hour)
		opt := Options{LogDir: dir, Mode: ModeAlone, Where: "here", Alone: true, Now: clock, Also: ids, Clock: func() time.Time { return clock }}
		for _, r := range Apply(context.Background(), run, opt) {
			if strings.Contains(r.Detail, "waits for the next run") && r.State != "bad" {
				t.Errorf("hour %d: %s waits as %q", n, r.ID, r.State)
			}
		}
		return fixed
	}
	// Never tried come first, in the catalogue's order; an update starts only
	// when its longest time still ends within the 55 minutes: windows-updates
	// (50) at 0, choco-updates (45) not at 20, maker-updates (30) at 20,
	// program-updates (50) not at 40.
	if got := strings.Join(hour(0), ","); got != "windows-updates,maker-updates" {
		t.Fatalf("hour 0: %s", got)
	}
	// choco-updates, never tried, goes first; maker-updates waits its day.
	if got := strings.Join(hour(1), ","); got != "choco-updates" {
		t.Fatalf("hour 1: %s", got)
	}
	// windows-updates, which has no day between tries and is wrong every
	// hour here, does not keep program-updates, tried two days ago, waiting.
	if got := strings.Join(hour(2), ","); got != "program-updates" {
		t.Fatalf("hour 2: %s", got)
	}
	// Asked for, none of this applies: the person waits as long as it takes.
	fixed = nil
	asked := Options{LogDir: dir, Mode: "asked", Now: clock, Only: ids, Clock: func() time.Time { return clock }}
	Apply(context.Background(), run, asked)
	if len(fixed) != len(ids) {
		t.Errorf("asked: fixed %v", fixed)
	}
}

// An update that restarted a program which did not start again is a failure
// whitehat itself caused, and it is marked so, here and from another host.
func TestDownIsMarked(t *testing.T) {
	c := control(t, "maker-updates")
	if !c.here() {
		t.Skip("the catalogue of this system has no maker-updates")
	}
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			return "bad:1 program has a newer build from its maker: Docker Desktop 4.103.0", nil
		case c.Fix:
			return "down:Docker Desktop (it has not started again; the containers it runs are stopped with it)", nil
		}
		return "ok", nil
	}
	dir := t.TempDir()
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	opt := Options{LogDir: dir, Mode: ModeAlone, Where: "here", Alone: true, Now: now, Also: []string{"maker-updates"}}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == "maker-updates" && (r.State != "failed" || !strings.Contains(r.Detail, Down+"Docker Desktop")) {
			t.Errorf("result: %+v", r)
		}
	}
	acts := Alone(dir, now.Add(-time.Hour))
	if len(acts) != 1 || !acts[0].Down || acts[0].Fixed {
		t.Fatalf("acts: %+v", acts)
	}
	rows := []map[string]string{{"kind": "act", "at": now.Format(time.RFC3339), "control": "maker-updates", "outcome": "failed", "detail": acts[0].Detail},
		{"kind": "act", "at": now.Format(time.RFC3339), "control": "choco-updates", "outcome": "failed", "detail": "the fix failed: exit 1"}}
	rem := FromRows("den", rows, now.Add(-time.Hour))
	if len(rem.Acts) != 2 {
		t.Fatalf("rows: %+v", rem.Acts)
	}
	for _, a := range rem.Acts {
		if a.Down != (a.Control.ID == "maker-updates") {
			t.Errorf("%s: down %v", a.Control.ID, a.Down)
		}
	}
}

// Asked without -only, the protections are put right and no update is
// installed; named, it is.
func TestAskedLeavesUpdates(t *testing.T) {
	var fixed []string
	run := func(_ context.Context, command, _ string) (string, error) {
		for _, c := range Controls {
			switch command {
			case c.Check:
				return "bad:wrong", nil
			case c.Fix:
				fixed = append(fixed, c.ID)
				return "", nil
			}
		}
		return "ok", nil
	}
	opt := Options{LogDir: t.TempDir(), Mode: "asked", Now: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	res := Apply(context.Background(), run, opt)
	for _, id := range fixed {
		if c := control(t, id); c.Repeats || c.Manual {
			t.Errorf("asked without -only, %s was run", id)
		}
	}
	n := 0
	for _, r := range res {
		if r.Repeats {
			n++
			if r.State != "bad" || !strings.Contains(r.Detail, "-only "+r.ID) {
				t.Errorf("%s: %s %q", r.ID, r.State, r.Detail)
			}
		}
	}
	if n == 0 || len(fixed) == 0 {
		t.Fatalf("no update or no protection in this catalogue: %d, %v", n, fixed)
	}
	fixed = nil
	opt.Only = []string{res[0].ID}
	for _, r := range res {
		if r.Repeats {
			opt.Only = []string{r.ID}
			break
		}
	}
	Apply(context.Background(), run, opt)
	if len(fixed) != 1 || fixed[0] != opt.Only[0] {
		t.Errorf("named %v, ran %v", opt.Only, fixed)
	}
}

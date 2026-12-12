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
		if i := strings.Index(cmd, "$_.Name -like 'TS_*' -or $_.Name -like 'DOCKER_*'"); i < 0 || i > strings.Index(cmd, "& $ts") {
			t.Errorf("maker-updates runs with the account's TS_ and DOCKER_ settings: %.80s", cmd)
		}
	}
	// scoop is a script in the account's own folder: whitehat, which runs
	// with administrator rights, never runs it, and may not be told to alone.
	if sc := control(t, "scoop-updates"); sc.Also || sc.Safe || !sc.Partial || strings.Contains(sc.Check+sc.Fix, "& $s") || strings.Contains(sc.Fix, "Set-ExecutionPolicy") || !strings.Contains(sc.Fix, "scoop update *") || sc.MayAlone([]string{"scoop-updates"}) {
		t.Errorf("whitehat runs scoop: %+v", sc)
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
	appendLog(dir, logEntry{At: start.Add(-48 * time.Hour), ID: "program-updates", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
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

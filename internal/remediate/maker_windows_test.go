package remediate

import (
	"context"
	"strings"
	"testing"

	"whitehat/internal/winps"
)

// MakerAsk reads what a program wrote, whatever way it ended, stops one that
// does not answer in time, and says when one could not be started. Run in
// Windows PowerShell against harmless programs of Windows' own.
func TestMakerAsk(t *testing.T) {
	sys := winps.System32()
	out, err := Local(context.Background(), "$ErrorActionPreference = 'Continue'; "+makerAsk+
		`$a = MakerAsk '`+sys+`\cmd.exe' '/c echo  Current: 1.2.3, Latest: 1.4.0. & echo.& echo a warning 1>&2& exit 3' 40; 'said:' + ($a.l -join '|') + ' late:' + $a.late; `+
		`$sw = [Diagnostics.Stopwatch]::StartNew(); $b = MakerAsk '`+sys+`\PING.EXE' '-n 60 127.0.0.1' 2; `+
		`'slow: late:' + $b.late + ' lines:' + @($b.l).Count + ' quick:' + ($sw.Elapsed.TotalSeconds -lt 20); `+
		`$c = MakerAsk 'C:\whitehat-no-such-folder\none.exe' 'x' 2; 'none: late:' + $c.late + ' ' + ($c.l -join '|'); `+
		// A variable taken out of this command's environment is not handed on.
		`$env:TS_WHITEHAT_TEST = 'set'; Get-ChildItem Env: | Where-Object { $_.Name -like 'TS_*' -or $_.Name -like 'DOCKER_*' } | ForEach-Object { [Environment]::SetEnvironmentVariable($_.Name, $null, 'Process') }; `+
		`$d = MakerAsk '`+sys+`\cmd.exe' '/c echo [%TS_WHITEHAT_TEST%]' 40; 'env:' + ($d.l -join '|'); 'code:[' + $LASTEXITCODE + ']'`, "")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	got := strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{
		"said:Current: 1.2.3, Latest: 1.4.0.|a warning late:False\n",
		"slow: late:True lines:0 quick:True\n",
		"none: late:False could not be started: ",
		"env:[%TS_WHITEHAT_TEST%]\n",
		// The program's ending (3) is nothing the command ends with.
		"code:[]",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("MakerAsk: no %q in %q", want, got)
		}
	}
}

// makerAfter runs the two questions against stand-ins and then the end of
// the real check: ts and dd are the arguments cmd.exe gets in place of each
// updater's; "" has that one never answer (ping, stopped after a second).
func makerAfter(t *testing.T, ts, dd string) string {
	t.Helper()
	sys := winps.System32()
	c := control(t, "maker-updates")
	tail, ok := strings.CutPrefix(c.Check, makerLook)
	if !ok {
		t.Fatal("the maker-updates check is not built as this test expects")
	}
	stand := func(part, exe, asked, args string) string {
		q, prog := "'/c "+args+"' 40", sys+`\cmd.exe`
		if args == "" {
			q, prog = "'-n 60 127.0.0.1' 1", sys+`\PING.EXE`
		}
		s := strings.Replace(part, "MakerAsk "+exe+" '"+asked+"' 40", "MakerAsk '"+prog+"' "+q, 1)
		if s == part {
			t.Fatalf("the question to %s is not asked as this test expects", exe)
		}
		return s
	}
	script := "$ErrorActionPreference = 'Continue'; " + makerAsk +
		"$adm = $true; $hasTs = $true; $hasDd = $true; $hasCh = $false; $new = @(); $not = @(); $ans = @(); $off = $false; $tsNew = $false; $ddNew = $false; $tsTo = ''; " +
		stand(makerTs, "$ts", "update --dry-run", ts) + stand(makerDd, "$dd", "desktop update --check-only", dd) + tail
	out, err := Local(context.Background(), script, "")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return lastLine(out)
}

// One updater that does not answer no longer costs the answers of the
// others: it is named, and what the others said is still read.
func TestMakerOneHangs(t *testing.T) {
	const tsNew, tsNone = "echo Current: 1.90.1, Latest: 1.92.3.", "echo 1.92.3 is the latest: no update needed"
	const ddNone, ddNew = "echo Docker Desktop 4.50.0 is already the latest version", "echo A new version 4.51.0 of Docker Desktop is out"
	for _, c := range []struct{ ts, dd, want string }{
		// Both answer: as before.
		{tsNone, ddNone, "ok"},
		{tsNew, ddNew, "bad:2 programs have a newer build from its maker: Tailscale 1.92.3; Docker Desktop 4.51.0"},
		// Tailscale hangs: Docker Desktop's newer build is still found.
		{"", ddNew, "bad:1 program has a newer build from its maker: Docker Desktop 4.51.0"},
		// Docker Desktop hangs: Tailscale's newer build is still found.
		{tsNew, "", "bad:1 program has a newer build from its maker: Tailscale 1.92.3"},
		// Nothing newer among those that answered: the one that did not is named.
		{"", ddNone, "skip:could not ask Tailscale (it did not answer within 40 seconds)"},
		{tsNone, "", "skip:could not ask Docker Desktop (it did not answer within 40 seconds)"},
		{"", "", "skip:could not ask Tailscale (it did not answer within 40 seconds); Docker Desktop (it did not answer within 40 seconds)"},
		// An updater that ends with an error code is read by its words.
		{tsNone + "& exit 1", "echo Docker Desktop is not running& exit 1", "ok"},
		{"echo something else& exit 2", ddNone, "skip:could not ask Tailscale (it said: something else)"},
	} {
		if got := makerAfter(t, c.ts, c.dd); got != c.want {
			t.Errorf("Tailscale %q, Docker Desktop %q: the check said %q, want %q", c.ts, c.dd, got, c.want)
		}
	}
}

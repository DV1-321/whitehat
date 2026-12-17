//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"whitehat/internal/health"
	"whitehat/internal/winps"
	"whitehat/scripts"
)

// The script whitehat carries is run whole, in Windows' own PowerShell, with
// stand-ins for the few commands that would change or read this computer's
// task list and programs. What it would register must be what the rest of
// whitehat takes as its own tasks (health.Own).
func TestScheduleScript(t *testing.T) {
	if testing.Short() {
		t.Skip("runs PowerShell")
	}
	const admin = "$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
	if strings.Count(scripts.ScheduleReports, admin) != 1 {
		t.Fatal("the script no longer asks for administrator rights the way this test knows")
	}
	script := strings.Replace(scripts.ScheduleReports, admin, "$admin = $true", 1)
	const standins = `param([string]$EnvDir, [string]$Whitehat, [string]$HostName, [string]$Model, [switch]$AutoRemediate, [switch]$Watch, [switch]$Agent, [switch]$Remove)
$script:there = @{}
function Get-ScheduledTask($TaskName) { if ($script:there[$TaskName]) { [pscustomobject]@{ TaskName = $TaskName } } }
function Stop-ScheduledTask($TaskName) { Add-Content -LiteralPath $env:WH_TEST_OUT -Value "stop $TaskName" }
function Start-ScheduledTask($TaskName) { Add-Content -LiteralPath $env:WH_TEST_OUT -Value "start $TaskName" }
function Unregister-ScheduledTask($TaskName, [switch]$Confirm) { $script:there.Remove($TaskName); Add-Content -LiteralPath $env:WH_TEST_OUT -Value "remove $TaskName" }
function Get-CimInstance { }
function Stop-Process { throw 'the test stops no program' }
function Start-Sleep { }
function Register-ScheduledTask($TaskName, $Action, $Trigger, $Settings, $Principal, $RunLevel, [switch]$Force) {
  $script:there[$TaskName] = $true
  $o = [ordered]@{ name = $TaskName; state = 'Ready'; program = $Action.Execute; arguments = $Action.Arguments; level = "$($Principal.RunLevel)$RunLevel"; logon = "$($Principal.LogonType)"; boot = [bool]@($Trigger | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' }).Count; triggers = @($Trigger).Count; limit = "$($Settings.ExecutionTimeLimit)" }
  Add-Content -LiteralPath $env:WH_TEST_OUT -Value ('task ' + ($o | ConvertTo-Json -Compress))
}
if ($Remove) { foreach ($n in 'whitehat live watch', 'whitehat agent round') { $script:there[$n] = $true } }
& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SCRIPT')))) @PSBoundParameters
`
	old := scheduleScript
	defer func() { scheduleScript = old }()
	scheduleScript = strings.Replace(standins, "SCRIPT", base64.StdEncoding.EncodeToString([]byte(script)), 1)

	// A folder with spaces and a program of whitehat's name that does nothing.
	root := filepath.Join(t.TempDir(), "my files")
	env, exe, log := filepath.Join(root, "env"), filepath.Join(root, "whitehat.exe"), filepath.Join(root, "log.txt")
	if err := os.MkdirAll(env, 0o750); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(winps.System32(), "whoami.exe"))
	if err != nil {
		t.Skip(err)
	}
	if os.WriteFile(exe, b, 0o700) != nil || os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("x"), 0o600) != nil {
		t.Fatal("the trial folder was not made")
	}
	run := func(switches string) (string, []string) {
		t.Helper()
		os.Remove(log)
		var out bytes.Buffer
		if err := runSchedule(context.Background(), &out, switches, "WH_TEST_OUT="+log, "E="+env, "X="+exe); err != nil {
			t.Fatalf("%s: %v\n%s", switches, err, out.String())
		}
		b, err := os.ReadFile(log)
		if err != nil {
			t.Fatalf("%s did nothing: %s", switches, out.String())
		}
		return out.String(), strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r", "")), "\n")
	}

	_, lines := run("-EnvDir $env:E -Whitehat $env:X -HostName pc1 -AutoRemediate -Watch -Agent -Model 'llama3.1:8b'")
	var tasks []health.Task
	for _, l := range lines {
		j, ok := strings.CutPrefix(l, "task ")
		if !ok {
			continue
		}
		var task health.Task
		if err := json.Unmarshal([]byte(j), &task); err != nil {
			t.Fatalf("%v: %s", err, j)
		}
		if !task.Own(exe, env) {
			t.Errorf("%s is not taken as whitehat's own: %s %s", task.Name, task.Program, task.Arguments)
		}
		if task.Name == health.WatchTask && !strings.Contains(j, `"triggers":2,"limit":"PT0S"`) {
			t.Errorf("the live watch: %s", j)
		}
		tasks = append(tasks, task)
	}
	if len(tasks) != 7 {
		t.Errorf("%d tasks: %v", len(tasks), lines)
	}
	if there, from := health.WatchFromStart(tasks); !there || !from {
		t.Errorf("the live watch does not start with the computer: %+v", tasks)
	}
	for _, task := range tasks {
		if high := task.Name == health.WatchTask || task.Name == health.AloneTask; high != (task.Level == "Highest" && task.Logon == "S4U") {
			t.Errorf("%s runs with level %q, logon %q", task.Name, task.Level, task.Logon)
		}
	}
	if e, m, h := health.Set(tasks, exe); e != env || m != "llama3.1:8b" || h != "pc1" {
		t.Errorf("read back: %q %q %q", e, m, h)
	}
	if !slices.Contains(lines, "start "+health.WatchTask) {
		t.Errorf("the live watch was not started: %v", lines)
	}

	out, lines := run("-Remove")
	if want := []string{"stop whitehat live watch", "remove whitehat live watch", "stop whitehat agent round", "remove whitehat agent round"}; !slices.Equal(lines, want) || !strings.Contains(out, "Nothing of whitehat starts by itself now") {
		t.Errorf("-Remove: %q\n%s", lines, out)
	}

	// A refusal of the script is an error here, with its words.
	var said bytes.Buffer
	if err := runSchedule(context.Background(), &said, "-EnvDir $env:E -Whitehat C:\\not\\there.exe -Watch", "WH_TEST_OUT="+log, "E="+env); err == nil || !strings.Contains(said.String(), "not found") {
		t.Errorf("a missing program: %v\n%s", err, said.String())
	}
}

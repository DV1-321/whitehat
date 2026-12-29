package remediate

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
)

// UserTaskName is the scheduled task that runs the updaters of the account's
// own folder (Control.You) as that account, without administrator rights.
// The hourly task "whitehat auto remediation" has those rights, and so never
// runs them.
const UserTaskName = "whitehat updates as you"

// taskQuotes are the characters that could end a string in the task's
// command: the line breaks, the double quote that ends the command line's
// -Command, and every character Windows PowerShell reads as a single quote
// (' and the typographic ‘ ’ ‚ ‛), with the typographic double quotes for good
// measure. A path with one of them cannot be put into the task.
const taskQuotes = "'\"\r\n\u2018\u2019\u201a\u201b\u201c\u201d\u201e"

// userTask registers the task, or replaces it, for the account this runs as:
// every hour while that account is signed in, without administrator rights,
// running "<program> remediate -apply -auto -user -env <folder>". It changes
// nothing else. PowerShell is started through Windows' console host, so that and the folder in WHITEHAT_TARGET;
// a quote (of any kind PowerShell knows) or a line break in either is
// refused, so neither can end the task's command.
const userTask = `$dir = $env:WHITEHAT_TARGET; ` +
	`if (-not $exe -or -not $dir -or $exe -match '[''"\r\n\u2018-\u201E]' -or $dir -match '[''"\r\n\u2018-\u201E]') { throw 'the program or the folder has a character that cannot be put into a task' }; ` +
	`$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name; ` +
	`$a = New-ScheduledTaskAction -Execute (Join-Path ([Environment]::SystemDirectory) 'conhost.exe') -Argument ('--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "& ''' + $exe + ''' remediate -apply -auto -user -env ''' + $dir + '''"'); ` +
	`$t = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(40) -RepetitionInterval (New-TimeSpan -Hours 1); ` +
	`$st = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 60) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; ` +
	`$pr = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited; ` +
	`Register-ScheduledTask -TaskName '` + UserTaskName + `' -Action $a -Trigger $t -Settings $st -Principal $pr -Force | Out-Null; 'registered'`

// RegisterUserTask registers the task "whitehat updates as you" for the
// account this runs as, starting exe for the environment folder dir. It is
// for Windows; elsewhere it says so.
func RegisterUserTask(ctx context.Context, exe, dir string) error {
	if thisOS != "windows" {
		return fmt.Errorf("the task %q is for Windows", UserTaskName)
	}
	if strings.ContainsAny(exe+dir, taskQuotes) {
		return fmt.Errorf("the task %q was not registered: the path of whitehat or of the folder %s has a quote or a line break in it, which cannot be put into a task", UserTaskName, dir)
	}
	out, err := Local(ctx, userTaskCommand(exe), dir)
	if err != nil {
		return fmt.Errorf("the task %q was not registered: %v", UserTaskName, err)
	}
	if lastLine(out) != "registered" {
		return fmt.Errorf("the task %q was not registered: %s", UserTaskName, oneLine(out))
	}
	return nil
}

// UserTaskHow is the other way to make the task "whitehat updates as you"
// for the environment folder dir, in words: the script in the zip of the
// release, from a PowerShell that is not elevated.
func UserTaskHow(dir string) string {
	return `from a PowerShell that is not elevated, in the unpacked zip of the release: .\scripts\Schedule-Reports.ps1 -EnvDir '` +
		strings.ReplaceAll(dir, "'", "''") + `' -UserUpdates`
}

// userTaskCommand sets $exe from its own base64 text, so that it cannot end a
// string or add a command, and registers the task.
func userTaskCommand(exe string) string {
	return "$exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString([]byte(exe)) + "')); " + userTask
}

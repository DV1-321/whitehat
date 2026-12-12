package remediate

import (
	"context"
	"encoding/base64"
	"fmt"
)

// UserTaskName is the scheduled task that runs the updaters of the account's
// own folder (Control.You) as that account, without administrator rights.
// The hourly task "whitehat auto remediation" has those rights, and so never
// runs them.
const UserTaskName = "whitehat updates as you"

// userTask registers the task, or replaces it, for the account this runs as:
// every hour while that account is signed in, without administrator rights,
// running "<program> remediate -apply -auto -user -env <folder>". It changes
// nothing else. The program comes in $exe and the folder in WHITEHAT_TARGET;
// a quote or a line break in either is refused, so neither can end the
// task's command.
const userTask = `$dir = $env:WHITEHAT_TARGET; ` +
	`if (-not $exe -or -not $dir -or $exe -match '[''"\r\n]' -or $dir -match '[''"\r\n]') { throw 'the program or the folder has a character that cannot be put into a task' }; ` +
	`$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name; ` +
	`$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -Command "& ''' + $exe + ''' remediate -apply -auto -user -env ''' + $dir + '''"'); ` +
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
	out, err := Local(ctx, userTaskCommand(exe), dir)
	if err != nil {
		return fmt.Errorf("the task %q was not registered: %v", UserTaskName, err)
	}
	if lastLine(out) != "registered" {
		return fmt.Errorf("the task %q was not registered: %s", UserTaskName, oneLine(out))
	}
	return nil
}

// userTaskCommand sets $exe from its own base64 text, so that it cannot end a
// string or add a command, and registers the task.
func userTaskCommand(exe string) string {
	return "$exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString([]byte(exe)) + "')); " + userTask
}

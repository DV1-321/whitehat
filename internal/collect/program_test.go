package collect

import "testing"

// Arguments can hold passwords; only the program survives.
func TestProgramOnly(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\App\app.exe" --token s3cret`:             `C:\Program Files\App\app.exe`,
		`C:\Program Files\App\app.exe /password:hunter2`:            `C:\Program Files\App\app.exe`,
		`powershell.exe -NoProfile -EncodedCommand AAAA`:            `powershell.exe`,
		`C:\Users\a\AppData\Local\Temp\x.EXE`:                       `C:\Users\a\AppData\Local\Temp\x.EXE`,
		`/usr/bin/fetch --login name:word https://example.com`:      `/usr/bin/fetch`,
		`/opt/backup/run.sh --key abc`:                              `/opt/backup/run.sh`,
		`  %windir%\system32\rundll32.exe thing.dll,Entry secret  `: `%windir%\system32\rundll32.exe`,
		`"unterminated quote --pw x`:                                `unterminated`,
		`cmd /c echo hunter2 > C:\out.bat`:                          `cmd`,
		`C:\tools\run.exe -p secret C:\other\thing.exe`:             `C:\tools\run.exe`,
		`C:\My Apps\tool -p secret C:\other\thing.exe`:              `C:\My`,
		`C:\a\tool word C:\b\x.exe`:                                 `C:\a\tool`,
		`python3 /home/a/job.py --token abc`:                        `python3`,
		``:                                                          ``,
	} {
		if got := ProgramOnly(in); got != want {
			t.Errorf("ProgramOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

// The new tables are in the pack with the redaction that drops arguments, and
// the live watch reads startup items.
func TestAutostartQueries(t *testing.T) {
	redact := map[string]string{}
	for _, q := range Pack {
		for col, how := range q.Redact {
			redact[q.Name+"."+col] = how
		}
	}
	if redact["scheduled_tasks.action"] != "program-only" || redact["crontab.command"] != "program-only" {
		t.Errorf("redaction = %v", redact)
	}
	found := false
	for _, q := range LivePack("windows") {
		found = found || q.Name == "startup_items"
	}
	if !found {
		t.Error("the live watch does not read startup items")
	}
}

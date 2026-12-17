package startup

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// systemd: a service for each job, and a timer beside those that do not keep
// running.

func unit(name string) string  { return "whitehat-" + short(name) + ".service" }
func timer(name string) string { return "whitehat-" + short(name) + ".timer" }

// escape keeps systemd from reading % and $ in a command for its own.
var (
	escape   = strings.NewReplacer("%", "%%", "$", "$$")
	unescape = strings.NewReplacer("%%", "%", "$$", "$")
)

func unitOf(j Job, p Plan) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("# %s", madeBy)
	line("[Unit]")
	line("Description=%s", j.Name)
	// A folder on a disk of its own is there before whitehat looks for it.
	line(`RequiresMountsFor="%s"`, strings.ReplaceAll(p.Env, "%", "%%"))
	line("")
	line("[Service]")
	if j.Keeps {
		line("Type=simple")
		line("Restart=always")
		line("RestartSec=60")
	} else {
		line("Type=oneshot")
		line("TimeoutStartSec=%dmin", j.Minutes)
	}
	if j.Root {
		// systemd names no home folder for root by itself.
		line("Environment=HOME=/root")
	} else {
		line("User=%s", p.User)
	}
	line("ExecStart=%s %s", escape.Replace(p.Exe), escape.Replace(Line(j.Args)))
	if j.Keeps {
		line("")
		line("[Install]")
		line("WantedBy=multi-user.target")
	}
	return b.String()
}

func timerOf(j Job) string {
	when := fmt.Sprintf("*-*-* %02d:%02d:00", j.Hour, j.Minute)
	switch {
	case j.Hour < 0:
		when = fmt.Sprintf("*-*-* *:%02d:00", j.Minute)
	case j.Monday:
		when = "Mon " + when
	case j.MonthOne:
		when = fmt.Sprintf("*-*-01 %02d:%02d:00", j.Hour, j.Minute)
	}
	boot := ""
	if j.Hour < 0 {
		boot = "OnBootSec=3min\n"
	}
	return "# " + madeBy + "\n[Unit]\nDescription=" + j.Name + "\n\n[Timer]\nOnCalendar=" + when + "\n" + boot +
		"Persistent=true\n\n[Install]\nWantedBy=timers.target\n"
}

// parseUnit reads a service file back. A command that is not in the shape
// whitehat writes comes back as it is, and is then not whitehat's own.
func parseUnit(text string) (program, args, user string) {
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "User":
			user = strings.TrimSpace(v)
		case "ExecStart":
			if program != "" { // whitehat writes one
				args += " ; " + v
				continue
			}
			program, args, _ = strings.Cut(unescape.Replace(strings.TrimSpace(v)), " ")
		case "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecCondition", "EnvironmentFile":
			args += " ; " + strings.TrimSpace(l)
		}
	}
	return program, args, user
}

const showProperties = "Id,LoadState,UnitFileState,ActiveState,SubState,Result,ExecMainStatus,ExecMainStartTimestamp,DropInPaths"

// parseShow reads what "systemctl show" says about several units.
func parseShow(out string) map[string]map[string]string {
	all := map[string]map[string]string{}
	for _, block := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n") {
		m := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				m[k] = strings.TrimSpace(v)
			}
		}
		if m["Id"] != "" {
			all[m["Id"]] = m
		}
	}
	return all
}

// systemdState fills in how each task stands.
func (s *System) systemdState(ctx context.Context, tasks []Task) error {
	args := []string{"show", "--no-pager", "--property=" + showProperties}
	for _, t := range tasks {
		args = append(args, unit(t.Name), timer(t.Name))
	}
	out, err := s.run(ctx, args...)
	if err != nil {
		return err
	}
	all := parseShow(out)
	for i := range tasks {
		systemdTask(&tasks[i], all[unit(tasks[i].Name)], all[timer(tasks[i].Name)])
	}
	return nil
}

func systemdTask(t *Task, service, timer map[string]string) {
	t.State = "Ready"
	switch service["ActiveState"] {
	case "active", "reloading", "activating", "deactivating":
		if !strings.HasPrefix(service["SubState"], "auto-restart") {
			t.State = "Running"
		}
	}
	// What starts it: its timer, or the computer itself.
	starts := service
	if t.Name != Watch && t.Name != News {
		starts = timer
	}
	t.Boot = strings.HasPrefix(starts["UnitFileState"], "enabled")
	waits := t.Name == Watch || t.Name == News || starts["ActiveState"] == "active"
	if service["LoadState"] == "masked" || t.State != "Running" && (!t.Boot || !waits) {
		t.State = "Disabled"
	}
	if r := service["Result"]; r != "" && r != "success" {
		t.Result, _ = strconv.ParseInt(service["ExecMainStatus"], 10, 64)
		if r != "exit-code" || t.Result == 0 {
			t.Result, t.Ended = -1, r
		}
	}
	if at, err := time.Parse("Mon 2006-01-02 15:04:05 MST", service["ExecMainStartTimestamp"]); err == nil {
		t.Last = at.UTC().Format(time.RFC3339)
	}
	// A file beside the service can change any part of it.
	for _, m := range []map[string]string{service, timer} {
		if d := m["DropInPaths"]; d != "" {
			t.Arguments += " ; changed by " + d
		}
	}
}

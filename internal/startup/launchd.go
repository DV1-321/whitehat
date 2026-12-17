package startup

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// launchd: one job for the whole computer ("daemon") each, in
// /Library/LaunchDaemons. Those start before anyone signs in.

func label(name string) string { return "whitehat." + short(name) }
func plist(name string) string { return label(name) + ".plist" }

func plistOf(j Job, p Plan) string {
	var b strings.Builder
	esc := func(s string) string {
		var e strings.Builder
		xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	text := func(key, value string) {
		fmt.Fprintf(&b, "\t<key>%s</key>\n\t<string>%s</string>\n", key, esc(value))
	}
	b.WriteString(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- ` + madeBy + ` -->
<plist version="1.0">
<dict>
`)
	text("Label", label(j.Name))
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range append([]string{p.Exe}, j.Args...) {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", esc(a))
	}
	b.WriteString("\t</array>\n")
	user, home := "root", "/var/root"
	if !j.Root {
		user, home = p.User, p.Home
		text("UserName", p.User)
	}
	fmt.Fprintf(&b, "\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>HOME</key>\n\t\t<string>%s</string>\n\t\t<key>USER</key>\n\t\t<string>%s</string>\n\t</dict>\n", esc(home), esc(user))
	b.WriteString("\t<key>ProcessType</key>\n\t<string>Background</string>\n")
	whole := func(key string, n int) string {
		return fmt.Sprintf("\t\t<key>%s</key>\n\t\t<integer>%d</integer>\n", key, n)
	}
	if j.Keeps {
		b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>60</integer>\n")
	} else {
		b.WriteString("\t<key>StartCalendarInterval</key>\n\t<dict>\n" + whole("Minute", j.Minute))
		if j.Hour >= 0 {
			b.WriteString(whole("Hour", j.Hour))
		}
		if j.Monday {
			b.WriteString(whole("Weekday", 1))
		}
		if j.MonthOne {
			b.WriteString(whole("Day", 1))
		}
		b.WriteString("\t</dict>\n")
	}
	if j.Keeps || j.Hour < 0 {
		b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// parsePlist reads a job's file back.
func parsePlist(b []byte) (program, args, user string) {
	d := xml.NewDecoder(bytes.NewReader(b))
	depth, key := 0, ""
	var words []string
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key", "string":
				var s string
				if d.DecodeElement(&s, &t) != nil {
					return "", "", ""
				}
				switch {
				case t.Name.Local == "key" && depth == 2: // plist, dict
					if key = s; key == "Program" { // whitehat writes none, and launchd goes by it
						return "", "", ""
					}
				case key == "ProgramArguments" && depth == 3:
					words = append(words, s)
				case key == "UserName" && depth == 2:
					user = s
				}
				continue
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
	if len(words) == 0 {
		return "", "", user
	}
	return words[0], Line(words[1:]), user
}

var (
	printLine   = regexp.MustCompile(`(?m)^\t(state|runs|last exit code|last terminating signal) = (.*)$`)
	leadingCode = regexp.MustCompile(`^-?\d+`)
	disabledRe  = regexp.MustCompile(`(?m)^\s*"(whitehat\.[a-z-]+)" => (?:disabled|true)\s*$`)
)

// launchdState fills in how each task stands.
func (s *System) launchdState(ctx context.Context, tasks []Task) error {
	off := map[string]bool{}
	if out, err := s.run(ctx, "print-disabled", "system"); err == nil {
		for _, m := range disabledRe.FindAllStringSubmatch(out, -1) {
			off[m[1]] = true
		}
	}
	for i := range tasks {
		out, err := s.run(ctx, "print", "system/"+label(tasks[i].Name))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		launchdTask(&tasks[i], out, err == nil, off[label(tasks[i].Name)])
	}
	return nil
}

func launchdTask(t *Task, out string, loaded, off bool) {
	if !loaded {
		t.State = "Disabled"
		return
	}
	t.State, t.Boot = "Ready", !off
	for _, m := range printLine.FindAllStringSubmatch(strings.ReplaceAll(out, "\r\n", "\n"), -1) {
		v := strings.TrimSpace(m[2])
		switch m[1] {
		case "state":
			if v == "running" {
				t.State = "Running"
			}
		case "runs":
			t.Runs, _ = strconv.Atoi(v)
		case "last exit code":
			// "0", "1", "78: EX_CONFIG" or "(never exited)"
			t.Result, _ = strconv.ParseInt(leadingCode.FindString(v), 10, 64)
		case "last terminating signal":
			// whitehat ends a job this way itself when it starts it again.
			if low := strings.ToLower(v); t.Result == 0 && !strings.HasPrefix(low, "killed") && !strings.HasPrefix(low, "terminated") {
				t.Result, t.Ended = -1, "signal: "+v
			}
		}
	}
}

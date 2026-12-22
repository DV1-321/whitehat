package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/glance"
	"whitehat/internal/health"
	"whitehat/internal/safefile"
)

// On Linux and macOS whitehat says how things stand in a notice on the desktop
// each time somebody signs in: a program there needs code in C for an icon by
// the clock, and whitehat has none. "whitehat install" sets it up for every
// account; it says something only to the person whose environment folder it
// is, and only fixed words and counts.

// Where the notice is set up; a test names folders of its own.
var (
	noticeAgent = "/Library/LaunchAgents/whitehat.notice.plist"                    // macOS
	noticeStart = "/etc/xdg/autostart/whitehat-notice.desktop"                     // Linux desktops
	extrasMark  = func() string { return filepath.Join(adminDir(), "extras.txt") } // the version they were last put in place for
)

func cmdNotice(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notice", flag.ExitOnError)
	env := fs.String("env", "", "environment folder (without it: your own, else the one whitehat looks after when it is yours)")
	after := fs.Duration("after", 0, "wait this long first: right after sign-in the desktop may not show notices yet")
	parse(fs, args)
	dir := *env
	if dir == "" {
		dir = noticeEnv(ctx)
	}
	if dir == "" || blankCharter(dir) {
		return nil // whitehat looks after nothing of this person's: nothing to say
	}
	if *after > 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(min(*after, 10*time.Minute)):
		}
	}
	now := time.Now()
	title, text := glance.Of(dir, now).Notice(openName(), now)
	return showNotice(ctx, title, text)
}

// noticeEnv is the environment folder of the person signed in: their own, or
// the one whitehat's jobs look after when that folder is theirs.
func noticeEnv(ctx context.Context) string {
	if own := pickEnv(""); own != "" {
		return own
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return ""
	}
	if env, _, _ := health.Set(tasks, installPath()); env != "" && ownedByMe(env) {
		return env
	}
	return ""
}

// openName says where a person opens whitehat on this computer.
func openName() string {
	switch {
	case thisOS == "darwin":
		return "Tenkai whitehat in Applications"
	case thisOS == "windows":
		return "Tenkai whitehat from the Start menu"
	}
	if _, err := os.Stat(menuFile); err == nil {
		return "Tenkai whitehat from your apps"
	}
	return "the page (whitehat ui in a terminal)"
}

// showNotice puts a notice on the desktop. The words go to the program as
// arguments of their own, never into a script or a shell.
func showNotice(ctx context.Context, title, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch thisOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/usr/bin/osascript",
			"-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run",
			title, text)
	case "linux":
		send := ""
		for _, p := range []string{"/usr/bin/notify-send", "/bin/notify-send"} {
			if _, err := os.Stat(p); err == nil {
				send = p
				break
			}
		}
		if send == "" {
			fmt.Println(title + ": " + text)
			return nil // a desktop without notify-send (libnotify)
		}
		cmd = exec.CommandContext(ctx, send, "--app-name=Tenkai whitehat", "--icon=security-high", "--", title, text)
	default:
		fmt.Println(title + ": " + text)
		return nil
	}
	// A helper the program leaves behind (a D-Bus service it started, say)
	// may hold its output open after the program has gone or been stopped at
	// the time limit; the notice does not wait for it longer than this.
	cmd.WaitDelay = 5 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the notice was not shown: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// putNotice sets the notice up for every account that signs in to a desktop,
// and says what it did, or "" where this computer has no desktop.
func putNotice(exe string) (string, error) {
	if thisOS == "darwin" {
		return "at each sign-in", safefile.WriteThrough(noticeAgent, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>whitehat.notice</string>
	<key>ProgramArguments</key>
	<array>
		<string>`+exe+`</string>
		<string>notice</string>
		<string>-after</string>
		<string>30s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
`), 0o644)
	}
	if _, err := os.Stat(filepath.Dir(noticeStart)); err != nil {
		return "", nil // no desktop starts programs at sign-in here
	}
	return "at each sign-in", safefile.WriteThrough(noticeStart, []byte(`[Desktop Entry]
Type=Application
Name=Tenkai whitehat notice
Comment=Says at sign-in whether whitehat needs you
Exec=`+exe+` notice -after 30s
Icon=security-high
Terminal=false
NoDisplay=true
`), 0o644)
}

// removeNotice takes the notice away again.
func removeNotice() {
	os.Remove(noticeAgent)
	os.Remove(noticeStart)
}

// freshenExtras puts the menu entry and the notice in place once for each
// version, as the setup program does on Windows at every update: an update
// by itself puts only the program in place here. It runs as root, from the
// hourly job.
func freshenExtras() {
	if thisOS != "linux" && thisOS != "darwin" || !elevated() || !isInstalled() || adminDir() == "" {
		return
	}
	mark := extrasMark()
	if b, err := safefile.Read(mark, 64); err == nil && strings.TrimSpace(string(b)) == Version {
		return
	}
	exe := installPath()
	if _, err := putMenu(exe); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the menu entry was not put in place:", err)
	}
	if _, err := putNotice(exe); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the notice at sign-in was not put in place:", err)
	}
	if err := safefile.WriteThrough(mark, []byte(Version+"\n"), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that:", err)
	}
}

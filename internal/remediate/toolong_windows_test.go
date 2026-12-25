package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A real command that does not end is stopped at its limit, and the error
// says that in words: before, it read "exit status 1: " and nothing more.
func TestLocalSaysTooLong(t *testing.T) {
	ctx := context.WithValue(context.Background(), shortKey{}, 2*time.Second)
	start := time.Now()
	out, err := Local(ctx, "Start-Sleep -Seconds 60; 'ok'", "")
	if err == nil {
		t.Fatalf("the command ended: %q", out)
	}
	if got := err.Error(); got != "it did not answer within 2 seconds, so whitehat stopped waiting" {
		t.Errorf("the error reads %q", got)
	}
	var tl *TooLongError
	if !errors.As(err, &tl) || tl.Away || tl.Most != 2*time.Second || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error is %#v", err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("stopping it took %v", took)
	}
	// A command that fails by itself still says what it said.
	if _, err := Local(context.Background(), "throw 'no such thing here'", ""); err == nil || !strings.Contains(err.Error(), "no such thing here") || errors.As(err, &tl) {
		t.Errorf("a failing command: %v", err)
	}
	// So does one whose caller gave up: that is not the command's limit.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Local(gone, "'ok'", ""); err == nil || errors.As(err, &tl) {
		t.Errorf("a cancelled command: %v", err)
	}
}

// Over SSH the same, naming the other computer. The stand-in ssh never ends.
func TestSSHSaysTooLong(t *testing.T) {
	// A loop of cmd.exe's own, so that no other program is left running
	// when the stand-in is stopped.
	standIn := filepath.Join(t.TempDir(), "ssh.cmd")
	if err := os.WriteFile(standIn, []byte("@echo off\r\n:again\r\ngoto again\r\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	was, wasElevated := sshClient, sshElevated
	defer func() { sshClient, sshElevated = was, wasElevated }()
	sshClient = func() (string, error) { return standIn, nil }
	sshElevated = func() bool { return false }
	for name, run := range map[string]Runner{
		"a fix's limit":      SSH("someone@example-host"),
		"a limit of its own": SSHFor("someone@example-host", 1500*time.Millisecond),
	} {
		want := "the other computer did not answer within 2 seconds, so whitehat stopped waiting"
		_, err := run(context.WithValue(context.Background(), shortKey{}, 2*time.Second), "Get-Date", "")
		var tl *TooLongError
		if err == nil || err.Error() != want || !errors.As(err, &tl) || !tl.Away {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A stand-in that fails at once is no time limit.
	if err := os.WriteFile(standIn, []byte("@echo off\r\necho no route 1>&2\r\nexit /b 255\r\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := SSH("someone@example-host")(context.Background(), "Get-Date", ""); err == nil || !strings.Contains(err.Error(), "no route") {
		t.Errorf("a failing ssh: %v", err)
	}
}

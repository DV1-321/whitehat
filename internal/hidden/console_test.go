package hidden

import (
	"os"
	"os/exec"
	"testing"
)

// What the program says still comes back, and how it ended too.
func TestConsole(t *testing.T) {
	if os.Getenv("WHITEHAT_TEST_CONSOLE") == "1" {
		os.Stdout.WriteString("said")
		os.Exit(3)
	}
	c := exec.Command(os.Args[0], "-test.run=TestConsole")
	c.Env = append(os.Environ(), "WHITEHAT_TEST_CONSOLE=1")
	Console(c)
	out, err := c.Output()
	if string(out) != "said" || c.ProcessState.ExitCode() != 3 {
		t.Errorf("%q, %v", out, err)
	}
}

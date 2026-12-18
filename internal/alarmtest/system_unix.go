//go:build linux || darwin

package alarmtest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Local is this computer.
func Local() System { return local{} }

type local struct{}

// realName is what the test account says it is; an account that does not
// say so is never removed.
const realName = "whitehat alarm test"

func (local) Antivirus() (bool, string) {
	return false, "whitehat tests the antivirus with its test file on Windows only"
}

func refusedAsVirus(error) bool { return false }

// tool is the full path of a system program from the system's own folders.
func tool(name string) (string, error) {
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := d + "/" + name
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not on this computer", name)
}

// run runs one system program with fixed arguments and a plain environment.
func run(ctx context.Context, name string, args ...string) (string, error) {
	p, err := tool(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

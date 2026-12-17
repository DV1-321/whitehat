package hostname

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// steady is the name under which other computers on the network see this Mac
// (System Settings, General, Sharing, "Local hostname"), without its ".local".
// It does not change with the network.
func steady() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil", "--get", "LocalHostName")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

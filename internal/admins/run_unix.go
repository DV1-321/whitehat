//go:build linux || darwin

package admins

// Running programs on Linux and macOS: the same rules as in package
// contain (run_unix.go there), kept apart so that neither package reaches
// into the other.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"whitehat/internal/wording"
)

// cmdTimeout bounds one command.
const cmdTimeout = 30 * time.Second

// execRun is the runFunc that really runs a program: argv[0], a fixed
// absolute path, with the rest of argv as its arguments, one each. There is
// no shell. The environment is fixed too, so that the programs answer in
// English and nothing inherited changes what they do.
func execRun(ctx context.Context, argv ...string) (string, error) {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return "", errors.New("refused: a program without a fixed path")
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	// Do not hang past the time limit when a child keeps the output open.
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("%s did not answer within %s", strings.Join(argv, " "), cmdTimeout)
	}
	if err != nil {
		said := strings.TrimSpace(errOut.String() + "\n" + out.String())
		if len(said) > 300 {
			said = wording.Cut(said, 300)
		}
		if said == "" {
			said = "it said nothing"
		}
		return out.String(), fmt.Errorf("%s did not work (%v): %s", strings.Join(argv, " "), err, said)
	}
	return out.String(), nil
}

func isRoot() bool { return os.Geteuid() == 0 }

// trustedBinary says why the program at path should not be run as root, or
// nil: it must be a plain file (after links) that root owns and only root
// may change.
func trustedBinary(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s is not a plain file, so whitehat does not run it as root", path)
	case !ok || s.Uid != 0 || st.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s could be changed by others than root, so whitehat does not run it as root", path)
	}
	return nil
}

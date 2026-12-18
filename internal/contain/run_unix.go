//go:build linux || darwin

package contain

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
)

// cmdTimeout bounds one command. nft, iptables and pfctl answer in well
// under a second; the limit is for one that hangs, for example on a lock.
const cmdTimeout = 30 * time.Second

// execRun is the runFunc that really runs a program: argv[0], a fixed
// absolute path, with the rest of argv as its arguments, one each. There is
// no shell: nothing is joined into a command line, and nothing in an
// argument is read as a command. The environment is fixed too, so that the
// programs answer in English and nothing inherited changes what they do.
func execRun(ctx context.Context, stdin string, argv ...string) (string, string, error) {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return "", "", errors.New("refused: a program without a fixed path")
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	// Do not hang past the time limit when a child keeps the output open.
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), errOut.String(), fmt.Errorf("%s did not answer within %s", strings.Join(argv, " "), cmdTimeout)
	}
	if err != nil {
		said := clip(errOut.String() + "\n" + out.String())
		if said == "" {
			said = "it said nothing"
		}
		return out.String(), errOut.String(), fmt.Errorf("%s did not work (%v): %s", strings.Join(argv, " "), err, said)
	}
	return out.String(), errOut.String(), nil
}

func isRoot() bool { return os.Geteuid() == 0 }

// trustedBinary says why the program at path should not be run as root, or
// nil: it must be a plain file (after links, such as Debian's alternatives)
// that root owns and only root may change.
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

// firstBinary is the first of paths that is there, or "" when none is. One
// that is there but not root's alone is an error, not a reason to try the next.
func firstBinary(paths []string) (string, error) {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := trustedBinary(p); err != nil {
			return "", err
		}
		return p, nil
	}
	return "", nil
}

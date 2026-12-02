//go:build !windows

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// isElevated reports whether the collector runs as root.
func isElevated() bool { return os.Geteuid() == 0 }

// unsafeBinary reports why a non-root user might be able to replace the
// osquery binary that the collector is about to run as root. It checks the
// file and every directory above it.
func unsafeBinary(path, platform string) string {
	me := uint32(os.Geteuid())
	p := path
	for {
		st, err := os.Lstat(p)
		if err != nil {
			return fmt.Sprintf("cannot inspect %s: %v", p, err)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return "cannot read file ownership"
		}
		perm := st.Mode().Perm()
		sticky := st.Mode()&os.ModeSticky != 0
		if sys.Uid != 0 && sys.Uid != me {
			return fmt.Sprintf("%s is owned by uid %d", p, sys.Uid)
		}
		if perm&0o022 != 0 && !(st.IsDir() && sticky) {
			return fmt.Sprintf("%s is writable by group or others (mode %04o)", p, perm)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
	}
}

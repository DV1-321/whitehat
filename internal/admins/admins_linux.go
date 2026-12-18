//go:build linux

package admins

import (
	"os"
	"regexp"
)

// GroupRe is the group names whitehat acts on. On Linux: "sudo", "wheel" or
// "admin".
var GroupRe = regexp.MustCompile(`^(sudo|wheel|admin)$`)

func local() system {
	return linuxSys{
		read:    os.ReadFile,
		run:     execRun,
		root:    isRoot,
		gpasswd: func() (string, error) { return firstBinary(gpasswdPaths) },
	}
}

// gpasswdPaths are where gpasswd is looked for, in this order. PATH is not
// searched.
var gpasswdPaths = []string{"/usr/bin/gpasswd", "/usr/sbin/gpasswd"}

// firstBinary is the first of paths that is there, or "" when none is. One
// that is there but not root's alone is an error, not a reason to try the
// next.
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

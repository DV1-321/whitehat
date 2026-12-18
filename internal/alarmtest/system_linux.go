//go:build linux

package alarmtest

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
)

// AddAccount adds an account without a home folder, with a shell that
// refuses sign-ins, and locks its password.
func (local) AddAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	shell := "/bin/false"
	for _, s := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if _, err := os.Stat(s); err == nil {
			shell = s
			break
		}
	}
	if _, err := run(ctx, "useradd", "--no-create-home", "--shell", shell, "--comment", realName, "--", name); err != nil {
		return err
	}
	_, err := run(ctx, "usermod", "--lock", "--", name)
	return err
}

// RemoveAccount removes the account, if it is there and says it is the
// test's.
func (local) RemoveAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	gecos, ok := passwdComment("/etc/passwd", name)
	switch {
	case !ok:
		return nil
	case gecos != realName:
		return errors.New("refused: that account was not made by the alarm test")
	}
	_, err := run(ctx, "userdel", "--", name)
	return err
}

// passwdComment is the comment field of an account in the password file.
func passwdComment(path, name string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		if len(parts) >= 5 && parts[0] == name {
			return parts[4], true
		}
	}
	return "", false
}

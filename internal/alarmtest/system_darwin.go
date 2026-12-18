//go:build darwin

package alarmtest

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// The test account's id is a free one from this range: above the ids macOS
// gives people's accounts, below those of its own services' groups.
const (
	firstID = 49000
	lastID  = 49999
)

// AddAccount adds a hidden account with no password and a shell that refuses
// sign-ins.
func (local) AddAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	out, err := run(ctx, "dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return err
	}
	id, ok := freeID(out)
	if !ok {
		return errors.New("no free account id")
	}
	user := "/Users/" + name
	for _, kv := range [][]string{
		nil,
		{"UniqueID", strconv.Itoa(id)},
		{"PrimaryGroupID", "20"},
		{"UserShell", "/usr/bin/false"},
		{"RealName", realName},
		{"NFSHomeDirectory", "/var/empty"},
		{"IsHidden", "1"},
		{"Password", "*"},
	} {
		if _, err := run(ctx, "dscl", append([]string{".", "-create", user}, kv...)...); err != nil {
			return err
		}
	}
	return nil
}

// freeID is the first id of the range that no account in dscl's list has.
func freeID(list string) (int, bool) {
	used := map[int]bool{}
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			if n, err := strconv.Atoi(f[1]); err == nil {
				used[n] = true
			}
		}
	}
	for id := firstID; id <= lastID; id++ {
		if !used[id] {
			return id, true
		}
	}
	return 0, false
}

// RemoveAccount removes the account, if it is there and says it is the
// test's.
func (local) RemoveAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	user := "/Users/" + name
	out, err := run(ctx, "dscl", ".", "-read", user, "RealName")
	switch {
	case err != nil && strings.Contains(out, "eDSRecordNotFound"):
		return nil
	case err != nil:
		return err
	case !strings.Contains(out, realName):
		return errors.New("refused: that account was not made by the alarm test")
	}
	_, err = run(ctx, "dscl", ".", "-delete", user)
	return err
}

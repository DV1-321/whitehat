//go:build !windows && !linux && !darwin

package alarmtest

import (
	"context"
	"errors"
)

// Local is this computer.
func Local() System { return local{} }

type local struct{}

var errNotHere = errors.New("the alarm test is not built for this system")

func (local) AddAccount(context.Context, string) error    { return errNotHere }
func (local) RemoveAccount(context.Context, string) error { return errNotHere }
func (local) Antivirus() (bool, string) {
	return false, "whitehat tests the antivirus with its test file on Windows only"
}

func refusedAsVirus(error) bool { return false }

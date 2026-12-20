//go:build !windows

package tray

import (
	"context"
	"errors"
)

// Here reports whether this computer can show the icon.
const Here = false

// ErrNotHere is what Run says on Linux and macOS.
var ErrNotHere = errors.New("the icon by the clock is for Windows; on Linux and macOS whitehat says how things stand in a notice when you sign in (whitehat notice)")

// Run says that there is no icon here.
func Run(context.Context, Options) error { return ErrNotHere }

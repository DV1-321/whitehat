//go:build !windows

package decoy

import (
	"context"
	"errors"
)

// Supported says whether decoy accounts and read auditing exist for this
// operating system.
const Supported = false

type local struct{}

var errWindows = errors.New("decoy accounts and the auditing of reads are built for Windows only; on this computer whitehat sees a decoy file that was changed or deleted, and nothing else")

func (local) AccountState(context.Context, string) (bool, bool, int, error) {
	return false, false, 0, errWindows
}
func (local) CreateAccount(context.Context, string) error { return errWindows }
func (local) DeleteAccount(context.Context, string) error { return errWindows }
func (local) FileAuditing(context.Context) (bool, error)  { return false, errWindows }
func (local) SetFileAuditing(context.Context, bool) error { return errWindows }
func (local) AuditFile(context.Context, string) error     { return errWindows }
func (local) UnauditFile(context.Context, string) error   { return errWindows }

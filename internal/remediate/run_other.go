//go:build !windows

package remediate

import (
	"context"
	"errors"
)

// Supported says whether the catalogue applies to this operating system.
const Supported = false

// Local has nothing to run here: the catalogue is Windows-only so far.
func Local(context.Context, string, string) (string, error) {
	return "", errors.New("the remediation catalogue covers Windows only so far")
}

//go:build !windows && !linux

package remediate

import (
	"context"
	"errors"
)

// Supported says whether the catalogue applies to this operating system.
const Supported = false

// A variable only so that the tests can model one system on any other.
var thisOS = ""

// Local has nothing to run here: the catalogue covers Windows and Linux.
func Local(context.Context, string, string) (string, error) {
	return "", errors.New("the remediation catalogue covers Windows and Linux only so far")
}

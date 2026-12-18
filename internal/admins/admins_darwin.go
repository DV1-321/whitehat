//go:build darwin

package admins

import "regexp"

// GroupRe is the group names whitehat acts on. On macOS only "admin".
var GroupRe = regexp.MustCompile(`^admin$`)

// local reads the group with dscl and changes it with dseditgroup. Untried
// on a real Mac: tested only against recorded output.
func local() system { return macSys{run: execRun, root: isRoot, trusted: trustedBinary} }

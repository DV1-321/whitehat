//go:build !windows && !linux && !darwin

package admins

import "regexp"

// GroupRe is the group names whitehat acts on. On this system none: it
// matches nothing.
var GroupRe = regexp.MustCompile(`[^\x00-\x{10FFFF}]`)

// local is nil: nothing is built here (ErrManual).
func local() system { return nil }

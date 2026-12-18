//go:build !windows && !darwin

package restoretest

// Local is nil here: nothing is built for Linux and the others. restic, Borg
// and Deja Dup need their password to read a backup back, which whitehat
// does not hold; Timeshift and Snapper keep their copies on the same disk as
// what they copy, so a copy read back from them proves little. Run says
// ErrNotBuilt.
func Local() System { return nil }

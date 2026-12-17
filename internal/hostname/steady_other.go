//go:build !darwin

package hostname

// steady is only needed on a Mac: elsewhere the name the system reports does
// not change with the network.
func steady() string { return "" }

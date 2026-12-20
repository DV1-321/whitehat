//go:build windows

package main

// ownedByMe is for the notice at sign-in, which Windows does not use: its
// icon by the clock names its folder.
func ownedByMe(string) bool { return false }

//go:build !windows

package winps

// Elsewhere there are no Windows folders (see dirs_windows.go).

// System32 is "" off Windows.
func System32() string { return "" }

// Root is "" off Windows.
func Root() string { return "" }

// PowerShell is "" off Windows.
func PowerShell() string { return "" }

// ProgramFiles is "" off Windows.
func ProgramFiles() string { return "" }

// ProgramFolders is empty off Windows.
func ProgramFolders() []string { return nil }

// ProgramData is "" off Windows.
func ProgramData() string { return "" }

// Public is "" off Windows.
func Public() string { return "" }

// Env is environ as it is, off Windows.
func Env(environ []string) []string { return environ }

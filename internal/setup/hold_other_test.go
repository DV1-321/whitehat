//go:build !windows

package setup

import "os"

func openToRename(path string) (*os.File, error) { return os.Open(path) }

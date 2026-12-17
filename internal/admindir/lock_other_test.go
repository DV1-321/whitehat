//go:build !windows

package admindir

import "os"

func elevated() bool { return os.Geteuid() == 0 }

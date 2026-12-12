//go:build windows

package collect

import (
	"os"
	"path/filepath"
	"strings"

	"whitehat/internal/winps"
)

// isElevated reports whether the collector runs with administrator rights.
// Opening a physical drive for reading succeeds only in an elevated process.
func isElevated() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// unsafeBinary requires osquery to live under Program Files. Folders created
// directly under C:\ inherit permissions that let ordinary users change their
// contents, and so do parts of the Windows folder (C:\Windows\Temp, for one),
// which is why the Windows folder is not accepted. The collector runs elevated.
// (osquery's own CVE-2019-3567 advice was the same: keep it in Program Files.)
func unsafeBinary(path, platform string) string {
	lp := strings.ToLower(filepath.Clean(path))
	// The folders as the computer's registry names them: the account's own
	// environment may name a folder of its own (see winps).
	for _, d := range winps.ProgramFolders() {
		if strings.HasPrefix(lp, strings.ToLower(filepath.Clean(d))+`\`) {
			return ""
		}
	}
	return "it is outside Program Files, where a non-administrator may be able to replace it"
}

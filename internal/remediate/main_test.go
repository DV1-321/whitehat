package remediate

import (
	"os"
	"testing"
)

// The tests model a Windows computer, whatever system they run on: the
// image's build runs them on Linux.
func TestMain(m *testing.M) {
	thisOS = "windows"
	os.Exit(m.Run())
}

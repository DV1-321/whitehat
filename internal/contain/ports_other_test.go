//go:build !windows && !linux

package contain

import (
	"errors"
	"testing"
)

// On macOS and other systems nothing is built: the caller is told so, and
// no port counts as closed.
func TestPortsManual(t *testing.T) {
	if already, err := ClosePort(ctx, 8080); already || !errors.Is(err, ErrPortsManual) {
		t.Errorf("ClosePort: %v %v", already, err)
	}
	if err := OpenPort(ctx, 8080); !errors.Is(err, ErrPortsManual) {
		t.Errorf("OpenPort: %v", err)
	}
	if ports, err := ClosedPorts(ctx); ports != nil || err != nil {
		t.Errorf("ClosedPorts: %v %v", ports, err)
	}
}

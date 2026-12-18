//go:build !windows && !linux && !darwin

package admins

import (
	"errors"
	"testing"
)

// aGroup is a name of an administrators group elsewhere; GroupRe lets
// nothing through on this system.
const aGroup = "admin"

func TestManual(t *testing.T) {
	if ms, err := Members(ctx); ms != nil || !errors.Is(err, ErrManual) {
		t.Errorf("Members: %v %v", ms, err)
	}
	if err := Remove(ctx, "admin", "alice"); !errors.Is(err, ErrManual) {
		t.Errorf("Remove: %v", err)
	}
	if err := Add(ctx, "admin", "alice"); !errors.Is(err, ErrManual) {
		t.Errorf("Add: %v", err)
	}
}

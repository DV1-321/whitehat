package remediate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A real command that does not end is stopped at its limit, and the error
// says that in words.
func TestLocalSaysTooLong(t *testing.T) {
	ctx := context.WithValue(context.Background(), shortKey{}, time.Second)
	// exec: the shell becomes the sleeping program, so stopping it leaves
	// nothing behind that keeps the output open.
	out, err := Local(ctx, "exec sleep 60", "")
	if err == nil {
		t.Fatalf("the command ended: %q", out)
	}
	if got := err.Error(); got != "it did not answer within 1 second, so whitehat stopped waiting" {
		t.Errorf("the error reads %q", got)
	}
	var tl *TooLongError
	if !errors.As(err, &tl) || tl.Away || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error is %#v", err)
	}
	// A command that fails by itself still says what it said.
	if _, err := Local(context.Background(), "echo no such thing here; exit 3", ""); err == nil || !strings.Contains(err.Error(), "no such thing here") || errors.As(err, &tl) {
		t.Errorf("a failing command: %v", err)
	}
}

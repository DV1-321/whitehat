//go:build windows

package remediate

import (
	"context"
	"strings"
	"testing"
)

func TestFolderWarning(t *testing.T) {
	answer := "ok"
	run := func(ctx context.Context, command, target string) (string, error) { return answer, nil }
	if w := FolderWarning(context.Background(), run, `D:\envs\home`); w != "" {
		t.Fatalf("a fine folder warned: %q", w)
	}
	answer = `bad:these can also change it: BUILTIN\Users`
	w := FolderWarning(context.Background(), run, `D:\envs\home`)
	if !strings.Contains(w, `BUILTIN\Users`) || !strings.Contains(w, "-only env-acl") {
		t.Fatalf("warning = %q", w)
	}
}

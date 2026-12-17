package ui

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestStartWithThisComputer(t *testing.T) {
	var asked [][]string
	var refuse error
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host}
	s.Elevate = func(args []string) error { asked = append(asked, args); return refuse }
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, `action="/run/start-with#tools"`) {
		t.Fatal("the page does not offer it")
	}
	_, page, _ := do(t, s, "POST", "/run/start-with", nil)
	if len(asked) != 1 || !slices.Equal(asked[0][:5], []string{"tasks", "-register", "-env", s.Env, "-pause"}) || !strings.Contains(page, said("Approve the Windows prompt", "Type your password in the window")) {
		t.Errorf("%q", asked)
	}
	// The account that asks goes along.
	if a := asked[0]; len(a) != 7 || a[5] != "-for" || a[6] == "" {
		t.Errorf("without the account: %q", a)
	}
	refuse = errors.New("the prompt was refused")
	if _, page, _ := do(t, s, "POST", "/run/start-with", nil); !strings.Contains(page, "he prompt was refused") {
		t.Error("a refusal is not said")
	}
}

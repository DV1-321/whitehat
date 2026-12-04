package brief

import (
	"strings"
	"testing"
)

// A phone's findings get a question of their own kind, in whitehat's words.
func TestPhoneQuestions(t *testing.T) {
	for key, want := range map[string]string{
		"android/phone1/sideloaded":     "Did you install every one of these apps on phone1 yourself",
		"android/phone1/special-access": "Did you give these apps these rights on phone1 yourself",
		"android/phone1/patch-level":    "Is this how you mean your phone phone1 to be?",
		"change/phone1/apps":            "Did you install these apps on phone1 yourself?",
		"change/phone1/app-rights":      "Did you give these apps these rights on phone1 yourself?",
	} {
		if got := ask(key, "phone1"); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q", key, got)
		}
	}
}

package charter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/seal"
	"whitehat/internal/testutil"
)

// Only the rows of the two opt-in switches are outside the seal: every other
// byte of the charter, its wording and layout included, is under it.
func TestSameButSwitches(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	sealed := string(raw)
	if _, err := Parse(sealed); err != nil {
		t.Fatal(err)
	}
	at := strings.Index(sealed, "| auto_actions |")
	if at < 0 {
		t.Fatal("the fixture charter has no auto_actions row")
	}
	row := func(text string) string { return sealed[:at] + text + "\n" + sealed[at:] }
	same := map[string]string{
		"unchanged":              sealed,
		"notifications set":      row("| notifications | urgent |"),
		"sharing set":            row("| share_decisions | pool |"),
		"in capitals, spaced":    row("|  NOTIFICATIONS |   urgent |"),
		"a switch row twice":     row("| notifications | urgent |\n| notifications | urgent |"),
		"with a carriage return": row("| notifications | urgent |\r"),
	}
	for name, now := range same {
		if !seal.SameButSwitches([]byte(sealed), []byte(now)) {
			t.Errorf("%s: taken for a change under the seal", name)
		}
	}
	other := map[string]string{
		"the wording":            strings.Replace(sealed, "\n", "\nA sentence nobody sealed.\n", 1),
		"a trailing line":        sealed + "\n",
		"spaces in another row":  strings.Replace(sealed, "| auto_actions |", "|  auto_actions  |", 1),
		"a switch and the prose": row("| notifications | urgent |") + "more words\n",
		"another rule":           row("| auto_actions_also | guest-off |"),
	}
	for name, now := range other {
		if now == sealed {
			t.Fatalf("%s: the test changed nothing", name)
		}
		if seal.SameButSwitches([]byte(sealed), []byte(now)) {
			t.Errorf("%s: not taken for a change under the seal", name)
		}
	}
}

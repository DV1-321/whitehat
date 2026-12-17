package remediate

import (
	"strings"
	"testing"
)

// What a computer says about its updaters, and the targets of fixes: the text
// of a target never becomes more than a name.
func FuzzFound(f *testing.F) {
	f.Add("u:winget|C:\\x|\nu:nothing|a|b\nu:winget|again|", "Spooler", "pc1")
	f.Fuzz(func(t *testing.T, out, target, dest string) {
		seen := map[string]bool{}
		for _, x := range parseFound("windows", out) {
			if _, ok := UpdaterFor("windows", x.ID); !ok || seen[x.ID] || strings.ContainsAny(x.Where+x.Problem, "\r\n") {
				t.Fatalf("updater %+v", x)
			}
			seen[x.ID] = true
		}
		for _, k := range Kinds {
			title, does, err := Describe(k.ID, target)
			if err == nil && strings.ContainsAny(title+does, "\x00\r\n") {
				t.Fatalf("%s %q reads %q", k.ID, target, title)
			}
		}
		if ValidDest(dest) && (strings.HasPrefix(dest, "-") || strings.ContainsAny(dest, " \t\r\n'\"`$;|&<>")) {
			t.Fatalf("the address %q could be more than an address", dest)
		}
	})
}

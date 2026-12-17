package selfcheck

import (
	"strings"
	"testing"
)

// The list of hashes comes from the internet: a name in it is never a path.
func FuzzParseSums(f *testing.F) {
	f.Add([]byte(strings.Repeat("a", 64) + "  whitehat-windows-amd64.exe\r\n"))
	f.Add([]byte(strings.Repeat("a", 64) + "  ../x\n" + strings.Repeat("b", 64) + " *y\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for name, sum := range ParseSums(b) {
			if len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" || name == "" || name[0] == '.' || strings.ContainsAny(name, "/\\: \r\n\x00") {
				t.Fatalf("taken: %q %q", name, sum)
			}
		}
	})
}

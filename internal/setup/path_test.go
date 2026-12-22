package setup

import (
	"strings"
	"testing"
)

func TestPathWith(t *testing.T) {
	const dir = `C:\Program Files\whitehat`
	cases := []struct {
		name, in, want string
		changed        bool
	}{
		{"empty", "", dir, true},
		{"added last", `%SystemRoot%\system32;C:\Tools`, `%SystemRoot%\system32;C:\Tools;` + dir, true},
		{"trailing separator", `C:\Tools;`, `C:\Tools;` + dir, true},
		{"already there", `C:\Tools;` + dir, `C:\Tools;` + dir, false},
		{"other case", `c:\program files\WHITEHAT;C:\Tools`, `c:\program files\WHITEHAT;C:\Tools`, false},
		{"trailing backslash", dir + `\;C:\Tools`, dir + `\;C:\Tools`, false},
		{"quoted", `"` + dir + `";C:\Tools`, `"` + dir + `";C:\Tools`, false},
		{"a longer name is another folder", dir + `-old`, dir + `-old;` + dir, true},
	}
	for _, c := range cases {
		got, changed := PathWith(c.in, dir)
		if got != c.want || changed != c.changed {
			t.Errorf("%s: PathWith(%q) = %q, %v; want %q, %v", c.name, c.in, got, changed, c.want, c.changed)
		}
	}
	if got, changed := PathWith(`C:\Tools`, `C:\a;b`); changed || got != `C:\Tools` {
		t.Errorf("a folder with a separator in its name was added: %q", got)
	}
	long := strings.Repeat(`C:\x;`, MaxPath/5)
	if got, changed := PathWith(long, dir); changed || got != long {
		t.Error("a path over the limit was made longer")
	}
}

func TestPathWithout(t *testing.T) {
	const dir = `C:\Program Files\whitehat`
	cases := []struct {
		name, in, want string
		changed        bool
	}{
		{"not there", `%SystemRoot%\system32;C:\Tools`, `%SystemRoot%\system32;C:\Tools`, false},
		{"last", `%SystemRoot%\system32;` + dir, `%SystemRoot%\system32`, true},
		{"middle, other case, backslash", `C:\A;c:\program files\whitehat\;C:\B`, `C:\A;C:\B`, true},
		{"twice", dir + `;C:\A;"` + dir + `"`, `C:\A`, true},
		{"only entry", dir, ``, true},
		{"a longer name stays", dir + `-old;` + dir, dir + `-old`, true},
	}
	for _, c := range cases {
		got, changed := PathWithout(c.in, dir)
		if got != c.want || changed != c.changed {
			t.Errorf("%s: PathWithout(%q) = %q, %v; want %q, %v", c.name, c.in, got, changed, c.want, c.changed)
		}
	}
}

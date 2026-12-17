package hostname

import (
	"os"
	"strings"
	"testing"
)

func called(t *testing.T, names ...string) {
	was := system
	t.Cleanup(func() { system = was })
	system = func() []string { return names }
}

func TestOwn(t *testing.T) {
	long := strings.Repeat("a", 60)
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"desk-pc"}, "desk-pc"},
		{[]string{"web.example.com"}, "web.example.com"},
		{[]string{"pats-mac", "pats-mac.local"}, "pats-mac"},
		// A Mac whose network gives it another name.
		{[]string{"pats-mac", "dhcp-10-1-2-3.corp.example"}, "pats-mac"},
		// Too long with its domain, and too long without it.
		{[]string{long + ".local"}, long},
		{[]string{long + "-bbbbb.local"}, long + "-bb"},
		{[]string{"büro pc"}, "b-ro-pc"},
		{[]string{"電脳"}, ""},
		{nil, ""},
	} {
		called(t, c.names...)
		got := Own()
		if got != c.want || got != "" && !fits.MatchString(got) {
			t.Errorf("%q: %q, want %q", c.names, got, c.want)
		}
		if got != "" && !Is(got) {
			t.Errorf("%q does not know itself as %q", c.names, got)
		}
	}
}

func TestIs(t *testing.T) {
	for _, c := range []struct {
		names string
		name  string
		want  bool
	}{
		{"desk-pc", "DESK-PC", true},
		{"desk-pc", "desk-pc2", false},
		{"web.lab.example", "web", true},
		{"web", "web.lab.example", true},
		{"web.lab.example", "web.prod.example", false},
		// The network gave a Mac another domain since its inventory.
		{"pats-mac pats-mac.local", "Pats-Mac.lan", true},
		{"pats-mac dhcp-7.corp.example", "pats-mac.local", true},
		{"pats-mac pats-mac.local", "localhost", false},
		{"localhost", "localhost", false},
		{"desk-pc", "", false},
	} {
		called(t, strings.Fields(c.names)...)
		if got := Is(c.name); got != c.want {
			t.Errorf("%s: is it %q? %v", c.names, c.name, got)
		}
	}
}

// The computer this runs on knows its own name.
func TestThisComputer(t *testing.T) {
	name, err := os.Hostname()
	if err != nil || name == "" || strings.EqualFold(name, "localhost") {
		t.Skip("this computer has no name")
	}
	if !Exactly(name) || !Is(name) || Own() == "" || !Is(Own()) {
		t.Errorf("%q: names %q, own %q", name, Names(), Own())
	}
}

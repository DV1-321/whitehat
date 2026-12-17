package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/hostname"
	"whitehat/internal/snapshot"
)

// This computer is found in the charter by what its inventory called it, also
// when the network has given it another domain since, as a Mac gets; when two
// hosts could be it, none is.
func TestLocalHost(t *testing.T) {
	self := hostname.Own()
	if self == "" || self == "localhost" || strings.Contains(self, ".") {
		t.Skip("this computer's name has a domain of its own, or none at all")
	}
	for _, c := range []struct {
		name string
		said map[string]string // what the inventories call the hosts
		want string
	}{
		{"its own name", map[string]string{"here": self, "there": "other-pc"}, "here"},
		{"another domain", map[string]string{"here": strings.ToUpper(self) + ".elsewhere.example", "there": "other-pc"}, "here"},
		{"two of them", map[string]string{"here": self + ".elsewhere.example", "there": self + ".lan"}, ""},
		{"nobody", map[string]string{"here": "other-pc"}, ""},
	} {
		env := environment(t, "")
		os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
		for host, said := range c.said {
			s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, CollectedAt: now.Add(-time.Hour), Platform: "windows",
				Tables: map[string]snapshot.Table{"system_info": {Rows: []map[string]string{{"hostname": said}}}}}
			if err := s.Save(filepath.Join(env, "inventory", host+"-20261202T110000Z.json")); err != nil {
				t.Fatal(err)
			}
		}
		ch, err := charter.Load(filepath.Join(env, "CHARTER.md"))
		if err != nil {
			t.Fatal(err)
		}
		if got := LocalHost(env, ch, now); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

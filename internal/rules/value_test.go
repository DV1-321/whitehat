package rules

import "testing"

func TestValueMayNotCarryALink(t *testing.T) {
	mk := func(op, v string) error {
		r := Rule{ID: "odd-watch", Title: "An app with watch in its name is installed", Why: "The owner wanted to hear about apps like this one.",
			Todo: "Decide whether you still use it.", Severity: "medium", OS: "android", Table: "packages", Match: []Cond{{Column: "name", Op: op, Value: v}}}
		return r.Normalize()
	}
	if err := mk("contains", "watch"); err != nil {
		t.Fatal(err)
	}
	if err := mk("contains-any", "watch|clock"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"see http://example.com/fix", "www.example.com", "<b>x</b>", "$(calc)", "a|b"} {
		if mk("contains", v) == nil {
			t.Errorf("%q was accepted as a value", v)
		}
	}
}

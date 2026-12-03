package charter

import "testing"

func TestAdbCollector(t *testing.T) {
	const head = "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector | address |\n|---|---|---|---|---|\n"
	c, err := Parse(head + "| phone1 | android | medium | adb | 192.168.1.60 |\n| phone2 | android | low | | |\n| pad1 | ios | low | | |\n")
	if err != nil {
		t.Fatal(err)
	}
	p1, _ := c.Host("phone1")
	p2, _ := c.Host("phone2")
	if p1.Collector != "adb" || p1.ScanOnly() || p1.Address != "192.168.1.60" {
		t.Errorf("phone1: %+v", p1)
	}
	// Without a collector column an Android phone stays scan-only, as before.
	if p2.Collector != "none" || !p2.ScanOnly() {
		t.Errorf("phone2: %+v", p2)
	}
	for _, bad := range []string{
		"| pc | windows | low | adb | |",
		"| pad | ios | low | adb | |",
		"| phone | android | low | osquery | |",
		"| pc | windows | low | osquery | 192.168.1.5 |",
	} {
		if _, err := Parse(head + bad + "\n"); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

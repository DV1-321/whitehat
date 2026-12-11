package decide

import "testing"

// An answer about the devices on the network given before the finding listed
// its devices still covers the devices it was given on, and not one more or
// one at another address.
func TestLegacyDevicesAnswer(t *testing.T) {
	old := Decision{Key: "network/unlisted-devices", Severity: "low", Verdict: "expected",
		Substance: []string{"text:bd10ad11"},
		// Line breaks are kept as spaces in a stored detail.
		Detail: "Your computers had just talked to these addresses. - 192.168.1.1 (hardware address 34:98:b5:da:43:43), seen by box, other - 172.21.200.135 (hardware address 00:15:5d:1a:b6:aa), seen by box This comes from the list."}
	router := "192.168.1.1 (hardware address 34:98:b5:da:43:43)"
	if !old.Covers("low", []string{router}, "1 device", "") {
		t.Error("the router the answer was given on is not covered")
	}
	if old.Covers("low", []string{router, "192.168.1.50 (hardware address 34:98:b5:00:00:01)"}, "2 devices", "") {
		t.Error("a new device is covered")
	}
	if old.Covers("low", []string{"192.168.1.9 (hardware address 34:98:b5:da:43:43)"}, "1 device", "") {
		t.Error("the router's hardware address at another address is covered")
	}
	if old.Covers("medium", []string{router}, "1 device", "") {
		t.Error("a more severe finding is covered")
	}
	// Any other finding keeps its own reading of an old answer.
	other := old
	other.Key = "change/box/listeners"
	if other.Covers("low", []string{router}, "1 device", "") {
		t.Error("another finding's old answer was read line by line")
	}
}

// An answer about libraries built into programs, given when each library was
// one line with all its programs, covers the same programs one per line.
func TestLegacyBuiltModulesAnswer(t *testing.T) {
	old := Decision{Key: "built/box/modules", Severity: "high", Verdict: "expected",
		Substance: []string{"libexpat inside Git, Python", "zlib inside Git"}}
	if !old.Covers("high", []string{"libexpat inside Git", "libexpat inside Python", "zlib inside Git"}, "t", "d") {
		t.Error("the same programs one per line are not covered")
	}
	if !old.Covers("high", []string{"libexpat inside Python"}, "t", "d") {
		t.Error("fewer programs are not covered")
	}
	if old.Covers("high", []string{"libexpat inside Git", "libexpat inside Node.js"}, "t", "d") {
		t.Error("one more program is covered")
	}
	other := old
	other.Key = "packages/box/x"
	if other.Covers("high", []string{"libexpat inside Git"}, "t", "d") {
		t.Error("another finding's lines were split")
	}
}

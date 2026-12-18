package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/router"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
	"whitehat/internal/upnp"
)

func routerRun(t *testing.T, rd *router.Reading, listeners ...charter.Listener) (map[string]Finding, []Check) {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	c.Listeners = append(c.Listeners, listeners...)
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Router: rd, Now: Now})
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Key, "router/") {
			out[f.Key] = f
		}
	}
	var checks []Check
	for _, ch := range res.Checks {
		if ch.Name == "home router" {
			checks = append(checks, ch)
		}
	}
	return out, checks
}

func TestHomeRouter(t *testing.T) {
	rd := &router.Reading{At: Now.Add(-time.Hour), Host: "winbox", UPnP: true, Name: "Test Router", Location: "http://192.168.1.1:5000/rootDesc.xml",
		File: "router/router.json", SHA256: strings.Repeat("a", 64),
		Forwards: []upnp.Forward{
			{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 3389, Description: "remote", Enabled: true},
			{ExternalPort: 51413, Protocol: "UDP", InternalClient: "192.168.1.20", InternalPort: 51413, Enabled: true, LeaseSeconds: 7200},
			{ExternalPort: 8080, Protocol: "TCP", InternalClient: "192.168.1.77", InternalPort: 80, Enabled: true, RemoteHost: "203.0.113.5"},
			{ExternalPort: 9999, Protocol: "TCP", InternalClient: "192.168.1.77", InternalPort: 9999, Enabled: false},
		}}
	got, checks := routerRun(t, rd, charter.Listener{Host: "winbox", Port: 51413, Proto: "udp", Bind: "internet"})

	on, ok := got["router/winbox/upnp-on"]
	if !ok || on.Severity != "medium" || !strings.Contains(on.Recommendation, "http://192.168.1.1") || len(on.Fixes) != 0 {
		t.Errorf("upnp-on: %+v", on)
	}
	rdp, ok := got["router/winbox/forward-tcp-3389"]
	if !ok || rdp.Severity != "high" || !strings.Contains(rdp.Title, "192.168.1.20 (winbox)") || !strings.Contains(rdp.Detail, "Remote Desktop") ||
		len(rdp.Fixes) != 1 || rdp.Fixes[0].Kind != "router-close" || rdp.Fixes[0].Target != "tcp/3389" || !strings.Contains(rdp.Detail, `"remote"`) {
		t.Errorf("3389: %+v", rdp)
	}
	// One internet address only: a step lower than anyone on the internet.
	if web := got["router/winbox/forward-tcp-8080"]; web.Severity != "low" || !strings.Contains(web.Detail, "203.0.113.5 only") {
		t.Errorf("8080: %+v", web)
	}
	// The charter expects 51413 from the internet; 9999 is switched off.
	for _, k := range []string{"router/winbox/forward-udp-51413", "router/winbox/forward-tcp-9999"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s has a finding", k)
		}
	}
	if len(checks) != 1 || checks[0].Status != "fail" || !strings.Contains(checks[0].Note, "1 of them as the charter expects") || !strings.Contains(checks[0].Note, "1 switched off") {
		t.Errorf("checks: %+v", checks)
	}

	// UPnP off: nothing to find, and the check says so.
	got, checks = routerRun(t, &router.Reading{At: Now.Add(-time.Hour), Host: "winbox"})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "pass" {
		t.Errorf("off: %v %+v", got, checks)
	}
	// Old, or read on a computer the charter does not name: not taken as now.
	got, checks = routerRun(t, &router.Reading{At: Now.Add(-4 * 24 * time.Hour), Host: "winbox", UPnP: true, Forwards: rd.Forwards})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "skip" {
		t.Errorf("old: %v %+v", got, checks)
	}
	if got, checks = routerRun(t, &router.Reading{At: Now, Host: "nobody", UPnP: true, Forwards: rd.Forwards}); len(got) != 0 || len(checks) != 0 {
		t.Errorf("nobody: %v %+v", got, checks)
	}
	// None read yet: nothing said at all.
	if got, checks = routerRun(t, nil); len(got) != 0 || len(checks) != 0 {
		t.Errorf("none: %v %+v", got, checks)
	}
}

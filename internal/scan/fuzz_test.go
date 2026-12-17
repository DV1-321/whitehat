package scan

import "testing"

// What nmap and the ssh client print comes from the host that was asked.
func FuzzOutput(f *testing.F) {
	f.Add([]byte(`<nmaprun><host><address addr="192.0.2.1"/><ports><extraports state="closed" count="997"/><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`))
	f.Add([]byte(ProbeUser + "@192.0.2.1: Permission denied (publickey,password)."))
	f.Add([]byte("ssh: connect to host 192.0.2.1 port 22: Connection refused"))
	f.Fuzz(func(t *testing.T, b []byte) {
		tg := Target{Address: "192.0.2.1"}
		if ParseXML(b, &tg) == nil {
			for _, p := range tg.Open {
				if p < 1 || p > 65535 {
					t.Fatalf("port %d", p)
				}
			}
			if tg.Closed < 0 || tg.Filtered < 0 {
				t.Fatalf("counts %+v", tg)
			}
		}
		state, methods := ParseRefusal(b, tg.Address)
		if state != SSHOffered && state != SSHUnreached && state != SSHUnclear || state != SSHOffered && len(methods) > 0 {
			t.Fatalf("state %q, methods %v", state, methods)
		}
		for _, m := range methods {
			if !sshMethods[m] {
				t.Fatalf("method %q", m)
			}
		}
	})
}

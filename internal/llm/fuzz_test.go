package llm

import (
	"strings"
	"testing"
)

// Whatever a conversation holds, the names the owner calls private do not
// leave with it as words of their own, and swapping back gives the text again.
func FuzzHide(f *testing.F) {
	f.Add("PC-DEN (192.168.1.20) runs sshd for alice@example.org, C:\\Users\\Alice\\x, aa:bb:cc:dd:ee:ff")
	f.Add("host-1 and pc-den and fe80::1:2:3:4 and S-1-5-21-1-2-3-1001")
	f.Add("_192.168.1.1_ version 10.0.0.1 nas.lan pc-den.ts.net")
	f.Fuzz(func(t *testing.T, s string) {
		p := Private{Hosts: []string{"pc-den"}, Users: []string{"alice"}}
		h := newHider(p, []message{{"user", s}})
		got := h.hide(s)
		low := strings.ToLower(got)
		for _, name := range []string{"pc-den", "alice"} {
			if replaceWord(low, name, func() string { return "" }) != low {
				t.Fatalf("%q still holds %q", got, name)
			}
		}
		// (An account ID in the middle of a word is hidden too, and stays so.)
		if back := h.show(got); !strings.EqualFold(back, s) && !strings.Contains(h.sent, "s-1-5-21") {
			t.Fatalf("%q came back as %q (sent %q)", s, back, got)
		}
	})
}

// A model's reply is read as one JSON object or not at all.
func FuzzReply(f *testing.F) {
	f.Add(`Sure! {"path": "C:\Users\x"} done`, "the service x 7680")
	f.Add("<think>{</think>}{", "")
	f.Fuzz(func(t *testing.T, reply, corpus string) {
		var v map[string]any
		if err := ParseObject(reply, &v); err == nil && (!strings.Contains(reply, "{") || !strings.Contains(reply, "}")) {
			t.Fatalf("an object was read from %q", reply)
		}
		low := strings.ToLower(reply)
		if len(Ungrounded(reply, strings.ToLower(corpus))) == 0 && (strings.Contains(low, "https://") || strings.Contains(low, "<script") || strings.Contains(low, "$(")) {
			t.Fatalf("a link or code passed: %q", reply)
		}
	})
}

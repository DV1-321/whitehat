package badaddr

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/feeds"
)

// The addresses here are made up. Those meant to match are in 11.0.0.0/8,
// 22.0.0.0/8, 33.0.0.0/8 and 44.0.0.0/8, large public blocks of no home
// network, and in 3ffe::/16, an IPv6 block given back unused years ago;
// documentation addresses cannot serve, since they never match.

const feodoSample = `[
 {"ip_address":"11.2.3.4","port":443,"status":"online","hostname":null,"as_number":1,"as_name":"EXAMPLE","country":"ZZ","first_seen":"2026-12-01 10:00:00","last_online":"2026-12-17","malware":"QakBot"},
 {"ip_address":"22.1.2.3","port":"8080","status":"offline","malware":"Emotet"},
 {"ip_address":"3ffe:1::5","port":443,"status":"online","malware":"Dridex"},
 {"ip_address":"192.168.1.10","port":443,"status":"online","malware":"Emotet"},
 {"ip_address":"203.0.113.7","port":443,"status":"online","malware":"Emotet"},
 {"ip_address":"not an address","malware":"Emotet"},
 {"ip_address":"fe80::1%eth0","malware":"Emotet"},
 42,
 {"ip_address":"11.2.3.4","malware":"Again"}
]`

// ndjson writes DROP lines and a closing line that counts records ranges.
func ndjson(records int, lines ...string) string {
	return strings.Join(lines, "\n") + "\n" +
		fmt.Sprintf(`{"type":"metadata","timestamp":1797596804,"size":100,"records":%d,"copyright":"(c) example","terms":"https://example.org/terms"}`, records) + "\n"
}

func cidr(c, sbl string) string { return fmt.Sprintf(`{"cidr":%q,"sblid":%q,"rir":"arin"}`, c, sbl) }

var dropSample = ndjson(12,
	cidr("22.1.0.0/16", "SBL1"),
	cidr("33.0.0.0/12", "SBL2"),
	cidr("33.1.0.0/16", "SBL3"), // inside SBL2
	cidr("33.1.9.0/24", "SBL4"), // inside SBL3
	cidr("33.1.9.128/32", "SBL5"),
	cidr("10.0.0.0/7", "SBL6"),    // touches private addresses: left out, its public half too
	cidr("100.64.0.0/10", "SBL7"), // shared address space: left out
	cidr("0.0.0.0/0", "SBL8"),     // everything: left out
	cidr("44.0.0.0/7", "SBL9"),    // too wide to be a listing: left out
	"this is not json",
	cidr("300.1.2.0/24", "SBL10"),       // not an address: unread
	`{"type":"something-new","note":1}`, // another kind of line: passed over
	cidr("22.1.0.0/16", "SBL11"),        // the same range again: left out
)

var drop6Sample = ndjson(6,
	cidr("3ffe:100::/32", "SBL61"),
	cidr("3ffe:100:5::/48", "SBL62"),
	cidr("fc00::/7", "SBL63"),
	cidr("2001:db8::/32", "SBL64"),
	cidr("::ffff:44.1.0.0/112", "SBL65"), // IPv4 written in IPv6: read as 44.1.0.0/16
	cidr("::ffff:0:0/95", "SBL66"),       // touches IPv4 written in IPv6: left out
)

func parseSamples(t *testing.T) *List {
	t.Helper()
	l, err := Parse(strings.NewReader(feodoSample), strings.NewReader(dropSample), strings.NewReader(drop6Sample))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestParseBothFormats(t *testing.T) {
	l := parseSamples(t)
	got := map[string]Source{}
	for _, s := range l.Sources() {
		got[s.Key] = s
	}
	want := map[string]Source{
		// 11.2.3.4, 22.1.2.3, 3ffe:1::5 kept; two in special ranges and a
		// repeat left out; three entries unread.
		"feodo": {Key: "feodo", Loaded: true, Entries: 3, Unread: 3, LeftOut: 3},
		// Five kept; 10/7, 100.64/10, 0/0, 44/7 and the repeat left out; two
		// lines unread.
		"drop": {Key: "drop", Loaded: true, Entries: 5, Unread: 2, LeftOut: 5, Published: time.Unix(1797596804, 0).UTC()},
		// 3ffe:100::/32, 3ffe:100:5::/48 and 44.1.0.0/16 kept.
		"drop6": {Key: "drop6", Loaded: true, Entries: 3, LeftOut: 3, Published: time.Unix(1797596804, 0).UTC()},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s:\n got %+v\nwant %+v", k, got[k], w)
		}
	}
	if l.Len() != 11 {
		t.Errorf("Len() = %d, want 11", l.Len())
	}
	var keys []string
	for _, s := range l.Sources() {
		keys = append(keys, s.Key)
	}
	if strings.Join(keys, " ") != "feodo drop drop6" {
		t.Errorf("sources in order: %s", keys)
	}
}

func TestEmptyFeodoList(t *testing.T) {
	l, err := Parse(strings.NewReader(" [ ]\n"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := l.Sources()
	if !s[0].Loaded || s[0].Entries != 0 || s[0].Problem != "" || s[1].Loaded || s[2].Loaded || l.Len() != 0 {
		t.Fatalf("%+v", s)
	}
	if _, ok := l.Match(netip.MustParseAddr("11.2.3.4")); ok {
		t.Fatal("an empty list matched")
	}
}

func TestBrokenListIsAnError(t *testing.T) {
	l, err := Parse(strings.NewReader(`{"not":"a list"}`), strings.NewReader(dropSample), nil)
	if err == nil || !strings.Contains(err.Error(), "feodo") {
		t.Fatalf("err = %v", err)
	}
	s := l.Sources()
	if s[0].Loaded || s[0].Problem == "" || !s[1].Loaded {
		t.Fatalf("%+v", s)
	}
	if h, ok := l.Match(netip.MustParseAddr("22.1.200.1")); !ok || h.Detail != "SBL1" {
		t.Fatal("the list that could be read is not used")
	}
}

func TestMatch(t *testing.T) {
	l := parseSamples(t)
	cases := []struct {
		addr, source, detail, rng string // source "" for no match
	}{
		{"11.2.3.4", "feodo", "QakBot", "11.2.3.4/32"},
		{"11.2.3.5", "", "", ""},
		{"22.1.2.3", "feodo", "Emotet", "22.1.2.3/32"}, // also in SBL1: Feodo Tracker names it
		{"22.1.2.4", "drop", "SBL1", "22.1.0.0/16"},
		{"22.1.0.0", "drop", "SBL1", "22.1.0.0/16"},
		{"22.1.255.255", "drop", "SBL1", "22.1.0.0/16"},
		{"22.0.255.255", "", "", ""},
		{"22.2.0.0", "", "", ""},
		{"3ffe:1::5", "feodo", "Dridex", "3ffe:1::5/128"},
		{"3ffe:1::6", "", "", ""},
		{"3ffe:100:1::1", "drop", "SBL61", "3ffe:100::/32"},
		{"3ffe:100:5:ffff::9", "drop", "SBL62", "3ffe:100:5::/48"},
		{"3ffe:101::", "", "", ""},
		{"44.1.2.3", "drop", "SBL65", "44.1.0.0/16"},
		{"44.0.0.1", "", "", ""},   // 44.0.0.0/7 was too wide
		{"11.200.0.1", "", "", ""}, // only in 10.0.0.0/7, which was left out
	}
	for _, c := range cases {
		h, ok := l.Match(netip.MustParseAddr(c.addr))
		if ok != (c.source != "") {
			t.Errorf("%s: matched %v (%+v)", c.addr, ok, h)
			continue
		}
		if ok && (h.Source != c.source || h.Detail != c.detail || h.Range.String() != c.rng || h.Address.String() != c.addr) {
			t.Errorf("%s: %+v, want %s %s %s", c.addr, h, c.source, c.detail, c.rng)
		}
	}
}

func TestNestedRanges(t *testing.T) {
	l := parseSamples(t)
	// 33.0.0.0/12 holds 33.1.0.0/16, which holds 33.1.9.0/24, which holds
	// 33.1.9.128: each address is named by the narrowest range that holds it.
	for addr, want := range map[string]string{
		"33.0.0.0":       "SBL2",
		"33.0.255.255":   "SBL2",
		"33.1.0.0":       "SBL3",
		"33.1.8.255":     "SBL3",
		"33.1.9.0":       "SBL4",
		"33.1.9.127":     "SBL4",
		"33.1.9.128":     "SBL5",
		"33.1.9.129":     "SBL4",
		"33.1.9.255":     "SBL4",
		"33.1.10.0":      "SBL3",
		"33.1.255.255":   "SBL3",
		"33.2.0.0":       "SBL2",
		"33.15.255.255":  "SBL2",
		"33.16.0.0":      "",
		"32.255.255.255": "",
	} {
		h, ok := l.Match(netip.MustParseAddr(addr))
		if (want == "") == ok || (ok && h.Detail != want) {
			t.Errorf("%s: %+v %v, want %q", addr, h, ok, want)
		}
	}
}

// Many ranges inside one another and side by side, made at random: Match
// names the narrowest range that holds each address, as a plain search of
// every range does.
func TestNestedRangesAtRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	var lines []string
	var kept []netip.Prefix
	have := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if p = p.Masked(); have[p] {
			return
		}
		have[p] = true
		kept = append(kept, p)
		lines = append(lines, cidr(p.String(), "SBL-"+p.String()))
	}
	for i := 0; i < 400; i++ {
		// IPv4 in 33.0.0.0/8, from /8 to /32, so that ranges nest often.
		b := [4]byte{33, byte(rnd.Intn(4)), byte(rnd.Intn(8)), byte(rnd.Intn(256))}
		add(netip.PrefixFrom(netip.AddrFrom4(b), 8+rnd.Intn(25)))
		// IPv6 in 3ffe::/16, from /16 to /64.
		var c [16]byte
		c[0], c[1], c[2], c[3], c[4] = 0x3f, 0xfe, byte(rnd.Intn(4)), byte(rnd.Intn(4)<<6), byte(rnd.Intn(256))
		add(netip.PrefixFrom(netip.AddrFrom16(c), 16+rnd.Intn(49)))
	}
	l, err := Parse(nil, strings.NewReader(ndjson(len(lines), lines...)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != len(kept) {
		t.Fatalf("kept %d of %d", l.Len(), len(kept))
	}
	plain := func(a netip.Addr) (netip.Prefix, bool) {
		var best netip.Prefix
		for _, p := range kept {
			if p.Contains(a) && (!best.IsValid() || p.Bits() > best.Bits()) {
				best = p
			}
		}
		return best, best.IsValid()
	}
	var probes []netip.Addr
	for _, p := range kept {
		first, last := p.Addr(), lastAddr(p)
		probes = append(probes, first, last, first.Prev(), last.Next())
	}
	for i := 0; i < 5000; i++ {
		b := [4]byte{33, byte(rnd.Intn(4)), byte(rnd.Intn(8)), byte(rnd.Intn(256))}
		var c [16]byte
		c[0], c[1], c[2], c[3], c[4], c[5] = 0x3f, 0xfe, byte(rnd.Intn(4)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))
		probes = append(probes, netip.AddrFrom4(b), netip.AddrFrom16(c))
	}
	for _, a := range probes {
		if !a.IsValid() {
			continue
		}
		want, wok := plain(a)
		h, ok := l.Match(a)
		if ok != wok || (ok && (h.Range != want || h.Detail != "SBL-"+want.String())) {
			t.Fatalf("%s: got %+v %v, want %s %v", a, h, ok, want, wok)
		}
	}
	// The runs of each family are in order and do not overlap.
	for _, spans := range [][]span{l.v4, l.v6} {
		for i := range spans {
			if spans[i].hi.Less(spans[i].lo) || (i > 0 && !spans[i-1].hi.Less(spans[i].lo)) {
				t.Fatalf("run %d: %+v after %+v", i, spans[i], spans[i-1])
			}
		}
	}
}

func TestPrivateAddressesNeverMatch(t *testing.T) {
	feodo := `[` + strings.Join([]string{
		`{"ip_address":"10.1.2.3","malware":"X"}`,
		`{"ip_address":"192.168.1.1","malware":"X"}`,
		`{"ip_address":"172.16.0.9","malware":"X"}`,
		`{"ip_address":"127.0.0.1","malware":"X"}`,
		`{"ip_address":"169.254.1.1","malware":"X"}`,
		`{"ip_address":"100.64.0.1","malware":"X"}`,
		`{"ip_address":"100.127.255.254","malware":"X"}`,
		`{"ip_address":"224.0.0.251","malware":"X"}`,
		`{"ip_address":"255.255.255.255","malware":"X"}`,
		`{"ip_address":"0.0.0.0","malware":"X"}`,
		`{"ip_address":"192.0.2.1","malware":"X"}`,
		`{"ip_address":"198.51.100.1","malware":"X"}`,
		`{"ip_address":"::1","malware":"X"}`,
		`{"ip_address":"::","malware":"X"}`,
		`{"ip_address":"fd00::1","malware":"X"}`,
		`{"ip_address":"fe80::1","malware":"X"}`,
		`{"ip_address":"ff02::fb","malware":"X"}`,
		`{"ip_address":"2001:db8::1","malware":"X"}`,
		`{"ip_address":"3fff::1","malware":"X"}`,
		`{"ip_address":"::ffff:192.168.0.1","malware":"X"}`,
	}, ",") + `]`
	drop := ndjson(7,
		cidr("192.168.0.0/16", "P1"),
		cidr("192.160.0.0/11", "P2"), // holds 192.168.0.0/16: touches it, left out whole
		cidr("172.0.0.0/8", "P3"),
		cidr("100.0.0.0/8", "P4"),
		cidr("127.0.0.1/32", "P5"),
		cidr("198.18.0.0/16", "P6"),
		cidr("239.1.2.0/24", "P7"),
	)
	drop6 := ndjson(4,
		cidr("fe80::/10", "P8"),
		cidr("fc00::/6", "P9"),
		cidr("2001:db8:1::/48", "P10"),
		cidr("ff00::/8", "P11"),
	)
	l, err := Parse(strings.NewReader(feodo), strings.NewReader(drop), strings.NewReader(drop6))
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 0 {
		t.Fatalf("kept %d entries in private or reserved ranges: %+v", l.Len(), l.Sources())
	}
	for _, s := range l.Sources() {
		if s.LeftOut == 0 || s.Entries != 0 {
			t.Errorf("%+v", s)
		}
	}
	for _, a := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.9", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.251", "255.255.255.255",
		"0.0.0.0", "192.0.2.1", "203.0.113.9", "::1", "::", "fd00::1", "fe80::1", "fe80::1%eth0", "ff02::fb", "2001:db8::1", "::ffff:192.168.0.1", "::ffff:10.0.0.1",
		"172.20.1.1", "192.161.0.1"} {
		if h, ok := l.Match(netip.MustParseAddr(a)); ok {
			t.Errorf("%s matched: %+v", a, h)
		}
	}
	// A private address is never matched, whatever the lists hold.
	var empty List
	if _, ok := empty.Match(netip.MustParseAddr("10.0.0.1")); ok {
		t.Error("the empty list matched")
	}
	if _, ok := (*List)(nil).Match(netip.MustParseAddr("11.2.3.4")); ok {
		t.Error("no list matched")
	}
}

func TestIPv4WrittenInIPv6(t *testing.T) {
	l := parseSamples(t)
	for addr, want := range map[string]string{
		"::ffff:11.2.3.4":   "11.2.3.4/32",
		"::ffff:22.1.9.9":   "22.1.0.0/16",
		"::ffff:33.1.9.128": "33.1.9.128/32",
	} {
		h, ok := l.Match(netip.MustParseAddr(addr))
		if !ok || h.Range.String() != want || !h.Address.Is4() {
			t.Errorf("%s: %+v %v, want %s", addr, h, ok, want)
		}
	}
	// An IPv4 address the Feodo Tracker list writes in IPv6 matches too.
	l, err := Parse(strings.NewReader(`[{"ip_address":"::ffff:44.9.9.9","malware":"QakBot"}]`), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := l.Match(netip.MustParseAddr("44.9.9.9")); !ok || h.Range.String() != "44.9.9.9/32" {
		t.Errorf("%+v %v", h, ok)
	}
}

func TestLongLinesAreSkipped(t *testing.T) {
	drop := ndjson(3,
		cidr("22.1.0.0/16", "SBL1"),
		`{"cidr":"22.2.0.0/16","sblid":"`+strings.Repeat("x", 10000)+`"}`,
		cidr("22.3.0.0/16", "SBL3"),
	)
	l, err := Parse(nil, strings.NewReader(drop), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := l.Sources()[1]
	if s.Entries != 2 || s.Unread != 1 {
		t.Fatalf("%+v", s)
	}
	if h, ok := l.Match(netip.MustParseAddr("22.3.1.1")); !ok || h.Detail != "SBL3" {
		t.Fatal("the line after a long one was not read")
	}
}

func TestCap(t *testing.T) {
	maxEntries = 4
	t.Cleanup(func() { maxEntries = MaxEntries })
	l := parseSamples(t)
	if l.Len() != 4 {
		t.Fatalf("Len() = %d, want 4", l.Len())
	}
	s := l.Sources()
	if s[0].Entries != 3 || s[1].Entries != 1 || s[2].Entries != 0 || !strings.Contains(s[1].Problem, "4 of this one") || !strings.Contains(s[2].Problem, "3 of this one") || s[0].Problem != "" {
		t.Fatalf("%+v", s)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	put := func(src feeds.Source, body string, at time.Time) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(src.File))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
		if at.IsZero() {
			return
		}
		m, _ := json.Marshal(feeds.Meta{Source: src.Key, URL: src.URLs[0], FetchedAt: at.Add(-time.Hour), CheckedAt: at})
		if err := os.WriteFile(p+".meta.json", m, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)

	// Nothing downloaded: no error, nothing loaded, nothing matches.
	l, err := Load(dir)
	if err != nil || l.Len() != 0 {
		t.Fatalf("empty folder: %v, %d", err, l.Len())
	}
	for _, s := range l.Sources() {
		if s.Loaded || s.Problem != "" {
			t.Fatalf("%+v", s)
		}
	}

	// Two of the three: the third is simply not loaded.
	put(feeds.FeodoSource(), feodoSample, at)
	put(feeds.DROPSource(), dropSample, time.Time{})
	l, err = Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := l.Sources()
	if !s[0].Loaded || !s[0].CheckedAt.Equal(at) || !s[1].Loaded || !s[1].CheckedAt.IsZero() || s[2].Loaded || s[2].Problem != "" {
		t.Fatalf("%+v", s)
	}
	if h, ok := l.Match(netip.MustParseAddr("33.1.9.200")); !ok || h.Detail != "SBL4" {
		t.Fatalf("%+v %v", h, ok)
	}

	// A file that is there and cannot be read is an error; the others are
	// still used.
	put(feeds.FeodoSource(), "<html>busy</html>", at)
	l, err = Load(dir)
	if err == nil || !strings.Contains(err.Error(), "feodo") {
		t.Fatalf("err = %v", err)
	}
	if s := l.Sources()[0]; s.Loaded || s.Problem == "" || !s.CheckedAt.Equal(at) {
		t.Fatalf("%+v", s)
	}
	if _, ok := l.Match(netip.MustParseAddr("22.1.2.3")); !ok {
		t.Fatal("the lists that could be read are not used")
	}

	// A DROP file cut short (no closing line) is used, with a note.
	put(feeds.DROP6Source(), cidr("3ffe:100::/32", "SBL61")+"\n"+`{"cidr":"3ffe:2`, at)
	l, err = Load(dir)
	if s := l.Sources()[2]; !s.Loaded || s.Entries != 1 || s.Unread != 1 || !strings.Contains(s.Problem, "cut short") {
		t.Fatalf("%+v", s)
	}
	if err == nil || strings.Contains(err.Error(), "drop6") {
		t.Fatalf("err = %v", err)
	}
}

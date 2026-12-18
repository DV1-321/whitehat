package feeds

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Made-up entries in large public blocks of no home network (11.0.0.0/8,
// 22.0.0.0/8) and in 3ffe::/16, an IPv6 block given back unused.

const feodoTest = `[
 {"ip_address":"11.2.3.4","port":443,"status":"online","hostname":null,"as_number":1,"as_name":"EXAMPLE","country":"ZZ","first_seen":"2026-12-01 10:00:00","last_online":"2026-12-17","malware":"QakBot"},
 {"ip_address":"22.1.2.3","port":"8080","status":"offline","hostname":"host.example","as_number":2,"as_name":"EXAMPLE","country":"ZZ","first_seen":"2026-11-01 10:00:00","last_online":null,"malware":"Emotet"}
]`

// dropTest is a DROP file of n IPv4 ranges with its closing line.
func dropTest(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `{"cidr":"22.%d.%d.0/24","sblid":"SBL%d","rir":"arin"}`+"\n", i/256, i%256, 1000+i)
	}
	fmt.Fprintf(&b, `{"type":"metadata","timestamp":1797596804,"size":%d,"records":%d,"copyright":"(c) example","terms":"https://example.org/terms"}`+"\n", b.Len(), n)
	return b.String()
}

const drop6Test = `{"cidr":"3ffe:100::/32","sblid":"SBL61","rir":"ripencc"}
{"cidr":"3ffe:200:1::/48","sblid":"SBL62","rir":"arin"}
{"type":"metadata","timestamp":1797596804,"size":120,"records":2,"copyright":"(c) example","terms":"https://example.org/terms"}
`

// The lists are asked for at these addresses and kept at these paths; a
// change to either is a change to what whitehat downloads and where.
func TestAttackerSourcesArePinned(t *testing.T) {
	for _, c := range []struct {
		src             Source
		key, url, file  string
		license, licURL string
	}{
		{FeodoSource(), "feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "abusech/feodo-ipblocklist.json",
			"CC0 1.0 (public domain dedication)", "https://feodotracker.abuse.ch/blocklist/"},
		{DROPSource(), "drop", "https://www.spamhaus.org/drop/drop_v4.json", "spamhaus/drop_v4.json",
			"Spamhaus DROP terms: free of charge", "https://www.spamhaus.org/drop/terms/"},
		{DROP6Source(), "drop6", "https://www.spamhaus.org/drop/drop_v6.json", "spamhaus/drop_v6.json",
			"Spamhaus DROP terms: free of charge", "https://www.spamhaus.org/drop/terms/"},
	} {
		s := c.src
		if s.Key != c.key || len(s.URLs) != 1 || s.URLs[0] != c.url || s.File != c.file || s.License != c.license || s.LicenseURL != c.licURL {
			t.Errorf("%s: %+v", c.key, s)
		}
		if s.MaxBytes <= 0 || s.MaxBytes > 8<<20 || s.Validate == nil || s.Terms == "" {
			t.Errorf("%s: limit %d, validate %v, terms %q", c.key, s.MaxBytes, s.Validate != nil, s.Terms)
		}
	}
	if terms := DROPSource().Terms; !strings.Contains(terms, "once an hour") || !strings.Contains(terms, "once a day") || !strings.Contains(terms, "marketing") {
		t.Errorf("the Spamhaus terms are not recorded: %q", terms)
	}
}

func TestParseFeodo(t *testing.T) {
	l, err := ParseFeodo(strings.NewReader(feodoTest))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Servers) != 2 || l.Bad != 0 {
		t.Fatalf("%+v", l)
	}
	s := l.Servers[0]
	if s.Addr.String() != "11.2.3.4" || s.Port != 443 || !s.Online || s.Malware != "QakBot" || s.FirstSeen != "2026-12-01 10:00:00" || s.LastOnline != "2026-12-17" {
		t.Errorf("%+v", s)
	}
	if s := l.Servers[1]; s.Port != 8080 || s.Online || s.Malware != "Emotet" || s.LastOnline != "" {
		t.Errorf("%+v", s)
	}
	// The text of an entry is cleaned and cut: it ends up in reports.
	l, err = ParseFeodo(strings.NewReader(`[{"ip_address":" ::ffff:11.9.9.9 ","malware":"Bad\nName` + strings.Repeat("x", 200) + `","port":99999}, 7, {"ip_address":"11.1.1.1%eth0"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Servers) != 1 || l.Bad != 2 {
		t.Fatalf("%+v", l)
	}
	if s := l.Servers[0]; s.Addr.String() != "11.9.9.9" || strings.ContainsAny(s.Malware, "\n") || len(s.Malware) > 64 || s.Port != 0 {
		t.Errorf("%+v", s)
	}
}

func TestParseDROP(t *testing.T) {
	l, err := ParseDROP(strings.NewReader(drop6Test))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Ranges) != 2 || l.Records != 2 || l.Bad != 0 || !l.Published.Equal(time.Unix(1797596804, 0)) {
		t.Fatalf("%+v", l)
	}
	if r := l.Ranges[1]; r.Prefix.String() != "3ffe:200:1::/48" || r.SBL != "SBL62" {
		t.Errorf("%+v", r)
	}
	// Host bits written in a range are cleared; lines that cannot be read
	// are counted; a line of another type is passed over; no closing line
	// is said as -1.
	l, err = ParseDROP(strings.NewReader("{\"cidr\":\"22.1.2.3/16\",\"sblid\":\"SBL1\"}\r\n\r\nnot json\n{\"cidr\":\"22.1.0.0/33\"}\n{\"type\":\"other\"}\n{\"cidr\":\"" + strings.Repeat("1", 5000) + "\"}\n{\"cidr\":\"22.2.0.0/16\"}"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Ranges) != 2 || l.Ranges[0].Prefix.String() != "22.1.0.0/16" || l.Bad != 3 || l.Records != -1 || !l.Published.IsZero() {
		t.Fatalf("%+v", l)
	}
}

func TestValidateAttackerLists(t *testing.T) {
	dir := t.TempDir()
	check := func(src Source, body string) error {
		p := filepath.Join(dir, "file")
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
		return src.Validate(p)
	}
	for name, body := range map[string]string{
		"two servers":   feodoTest,
		"none today":    "[]",
		"none, set out": " [\n]\n",
	} {
		if err := check(FeodoSource(), body); err != nil {
			t.Errorf("Feodo Tracker, %s: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"empty":           "",
		"a web page":      "<html><body>busy</body></html>",
		"an object":       `{"ip_address":"11.2.3.4"}`,
		"null":            "null",
		"cut short":       feodoTest[:len(feodoTest)/2],
		"not addresses":   `[1, 2, 3]`,
		"a bad address":   `[{"ip_address":"11.2.3.4"},{"ip_address":"999.1.1.1"}]`,
		"no address":      `[{"malware":"Emotet"}]`,
		"something after": feodoTest + `{"more":1}`,
	} {
		if err := check(FeodoSource(), body); err == nil {
			t.Errorf("Feodo Tracker, %s: accepted", name)
		}
	}

	if err := check(DROPSource(), dropTest(150)); err != nil {
		t.Errorf("DROP: %v", err)
	}
	if err := check(DROP6Source(), drop6Test); err != nil {
		t.Errorf("DROP IPv6: %v", err)
	}
	whole := dropTest(150)
	for name, body := range map[string]string{
		"empty":            "",
		"a web page":       "<html><body>busy</body></html>\n",
		"cut short":        whole[:len(whole)/2],
		"no closing line":  strings.TrimSuffix(whole, "\n")[:strings.LastIndex(strings.TrimSuffix(whole, "\n"), "\n")+1],
		"a line too many":  `{"cidr":"22.200.0.0/16","sblid":"SBL9"}` + "\n" + whole,
		"a line it cannot": "garbage\n" + whole,
		"too few ranges":   dropTest(5),
		"the old format":   "; Spamhaus DROP List\n22.1.0.0/16 ; SBL1\n",
		"a bad range":      strings.Replace(whole, "22.0.1.0/24", "22.0.1.0/40", 1),
	} {
		if err := check(DROPSource(), body); err == nil {
			t.Errorf("DROP, %s: accepted", name)
		}
	}
	if err := check(DROP6Source(), ""); err == nil {
		t.Error("DROP IPv6, empty: accepted")
	}
}

// update answers for the two publishers by address, and notes what was asked.
type attackerNet struct {
	asked []string
	drop  string // what the IPv4 list says
}

func (n *attackerNet) RoundTrip(r *http.Request) (*http.Response, error) {
	n.asked = append(n.asked, r.Method+" "+r.URL.String())
	body := ""
	switch r.URL.String() {
	case "https://feodotracker.abuse.ch/downloads/ipblocklist.json":
		body = feodoTest
	case "https://www.spamhaus.org/drop/drop_v4.json":
		body = n.drop
	case "https://www.spamhaus.org/drop/drop_v6.json":
		body = drop6Test
	default:
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}
	if r.Body != nil && r.Body != http.NoBody {
		return nil, fmt.Errorf("a request with a body: %s", r.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func TestUpdateAttackerLists(t *testing.T) {
	net := &attackerNet{drop: dropTest(150)}
	st := NewStore(t.TempDir())
	st.Client = &http.Client{Transport: net}
	var log bytes.Buffer
	opt := UpdateOptions{Sources: []string{"feodo", "drop", "drop6"}, Log: &log, UserAgent: "whitehat/test"}
	if err := st.Update(context.Background(), opt); err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	// One plain GET of each list, at its own address, and nothing else.
	want := "GET https://feodotracker.abuse.ch/downloads/ipblocklist.json|GET https://www.spamhaus.org/drop/drop_v4.json|GET https://www.spamhaus.org/drop/drop_v6.json"
	if got := strings.Join(net.asked, "|"); got != want {
		t.Fatalf("asked:\n%s\nwant:\n%s", got, want)
	}
	for _, src := range []Source{FeodoSource(), DROPSource(), DROP6Source()} {
		m, ok := st.ReadMeta(src.File)
		if !ok || m.Source != src.Key || m.License != src.License || m.SHA256 == "" {
			t.Errorf("%s: %+v", src.Key, m)
		}
	}
	// The IPv4 list comes back broken: the copy whitehat has stays.
	net.drop = "<html>busy</html>"
	log.Reset()
	if err := st.Update(context.Background(), opt); err != nil {
		t.Fatalf("a failed list with a good copy failed the update: %v", err)
	}
	if !strings.Contains(log.String(), "FAILED, keeping the previous copy") {
		t.Errorf("log:\n%s", log.String())
	}
	b, _ := os.ReadFile(st.path(DROPSource().File))
	if string(b) != dropTest(150) {
		t.Error("the good copy was replaced")
	}
	// The sources are named in the error for a name it does not know.
	err := st.Update(context.Background(), UpdateOptions{Sources: []string{"nope"}})
	if err == nil || !strings.Contains(err.Error(), "feodo, drop, drop6") {
		t.Errorf("%v", err)
	}
}

// What is read from the lists is an address or a range, nothing else.
func FuzzParseAttackerLists(f *testing.F) {
	f.Add([]byte(feodoTest))
	f.Add([]byte(drop6Test))
	f.Add([]byte(`[{"ip_address":"::ffff:11.2.3.4"},{"ip_address":"fe80::1%1"},null,"x"]`))
	f.Add([]byte("{\"cidr\":\"::ffff:0:0/96\"}\n{\"type\":\"metadata\",\"records\":\"1\"}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if l, err := ParseFeodo(bytes.NewReader(b)); err == nil {
			for _, s := range l.Servers {
				if !s.Addr.IsValid() || s.Addr.Zone() != "" || s.Addr.Is4In6() || s.Port < 0 || s.Port > 65535 {
					t.Fatalf("taken: %+v", s)
				}
			}
		}
		if l, err := ParseDROP(bytes.NewReader(b)); err == nil {
			for _, r := range l.Ranges {
				if !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() || r.Prefix.Addr().Zone() != "" || strings.ContainsAny(r.SBL, "\r\n") {
					t.Fatalf("taken: %+v", r)
				}
			}
		}
	})
}

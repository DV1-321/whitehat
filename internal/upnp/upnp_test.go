package upnp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	ipConn2  = "urn:schemas-upnp-org:service:WANIPConnection:2"
	ipConn1  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	pppConn1 = "urn:schemas-upnp-org:service:WANPPPConnection:1"
)

// A router with IGD version 2, its connection service two devices down, as
// many home routers describe themselves.
const nestedIGD2 = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" configId="1">
<specVersion><major>1</major><minor>1</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
<friendlyName>Example Router</friendlyName>
<manufacturer>Example Maker</manufacturer>
<modelName>Model 100</modelName>
<UDN>uuid:00000000-0000-0000-0000-000000000001</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
<serviceId>urn:upnp-org:serviceId:L3Forwarding1</serviceId>
<SCPDURL>/L3F.xml</SCPDURL>
<controlURL>/ctl/L3F</controlURL>
<eventSubURL>/evt/L3F</eventSubURL>
</service>
</serviceList>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:2</deviceType>
<friendlyName>WAN Device</friendlyName>
<UDN>uuid:00000000-0000-0000-0000-000000000002</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId>
<SCPDURL>/WANCfg.xml</SCPDURL>
<controlURL>/ctl/CmnIfCfg</controlURL>
<eventSubURL>/evt/CmnIfCfg</eventSubURL>
</service>
</serviceList>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:2</deviceType>
<friendlyName>WAN Connection Device</friendlyName>
<UDN>uuid:00000000-0000-0000-0000-000000000003</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<SCPDURL>/WANIPCn.xml</SCPDURL>
<controlURL>/ctl/IPConn</controlURL>
<eventSubURL>/evt/IPConn</eventSubURL>
</service>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPv6FirewallControl:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPv6Firewall1</serviceId>
<SCPDURL>/WANIP6FC.xml</SCPDURL>
<controlURL>/ctl/IP6FCtl</controlURL>
<eventSubURL>/evt/IP6FCtl</eventSubURL>
</service>
</serviceList>
</device>
</deviceList>
</device>
</deviceList>
<presentationURL>http://192.168.1.1/</presentationURL>
</device>
</root>`

// A DSL router with IGD version 1 that connects over PPP.
const pppIGD1 = `<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName></friendlyName>
<modelName>DSL Box 7</modelName>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANDSLLinkConfig:1</serviceType>
<controlURL>/upnp/control/WANDSLLinkC1</controlURL>
</service>
<service>
<serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
<controlURL>/upnp/control/WANPPPConn1</controlURL>
</service>
</serviceList>
</device>
</deviceList>
</device>
</deviceList>
</device>
</root>`

// A router whose description gives a base address, and a control address
// relative to it.
const urlBaseIGD = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<URLBase>http://192.168.1.1:49000/</URLBase>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Base Router</friendlyName>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
<controlURL>upnp/control/WANPPPConn1</controlURL>
</service>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>upnp/control/WANIPConn1</controlURL>
</service>
</serviceList>
</device></deviceList>
</device></deviceList>
</device>
</root>`

// A media server: it answers, but has no forwards to list.
const mediaServer = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<device>
<deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
<friendlyName>Media Shelf</friendlyName>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType>
<controlURL>/ctl/ContentDir</controlURL>
</service></serviceList>
</device>
</root>`

// lan stands in for the home network: each address and port answers
// through its own handler, and every request is noted. Nothing leaves the
// test.
type lan struct {
	mu    sync.Mutex
	hosts map[string]http.Handler
	asked []string
}

func newLAN() *lan { return &lan{hosts: map[string]http.Handler{}} }

func (l *lan) handle(hostport string, h http.Handler) { l.hosts[hostport] = h }

func (l *lan) RoundTrip(req *http.Request) (*http.Response, error) {
	l.mu.Lock()
	l.asked = append(l.asked, req.Method+" "+req.URL.String())
	h := l.hosts[req.URL.Host]
	l.mu.Unlock()
	if h == nil {
		return nil, fmt.Errorf("nothing at %s", req.URL.Host)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func (l *lan) client() *http.Client { return &http.Client{Transport: l} }

func (l *lan) requests() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.asked...)
}

func serve(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, body)
	})
}

// reply is one answer to the search, as a router sends it.
func reply(from, location string) Answer {
	return Answer{From: netip.MustParseAddr(from), Data: []byte("HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=120\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
		"USN: uuid:00000000-0000-0000-0000-000000000001::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
		"EXT:\r\n" +
		"SERVER: ExampleOS/1.0 UPnP/1.1 ExampleRouter/1.0\r\n" +
		"Location: " + location + "\r\n\r\n")}
}

// heard returns a search that hears the given answers and keeps the probes.
func heard(probes *[]Probe, answers ...Answer) func(context.Context, []Probe, time.Duration) ([]Answer, error) {
	return func(_ context.Context, p []Probe, _ time.Duration) ([]Answer, error) {
		if probes != nil {
			*probes = p
		}
		return answers, nil
	}
}

func TestDiscoverPrefersTheGateway(t *testing.T) {
	l := newLAN()
	l.handle("192.168.1.77:2869", serve(strings.Replace(nestedIGD2, "Example Router", "Other Box", 1)))
	l.handle("192.168.1.1:5000", serve(nestedIGD2))
	var probes []Probe
	opt := Options{
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Search: heard(&probes,
			reply("192.168.1.77", "http://192.168.1.77:2869/desc.xml"),
			reply("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")),
		HTTP: l.client(),
	}
	r, err := Discover(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if r.Location != "http://192.168.1.1:5000/rootDesc.xml" || r.Name != "Example Router" {
		t.Errorf("found %s (%q), want the gateway's answer", r.Location, r.Name)
	}
	if r.ControlURL != "http://192.168.1.1:5000/ctl/IPConn" || r.ServiceType != ipConn2 {
		t.Errorf("control %s %s", r.ControlURL, r.ServiceType)
	}
	if got := l.requests(); len(got) != 1 || got[0] != "GET http://192.168.1.1:5000/rootDesc.xml" {
		t.Errorf("asked %q, want only the gateway's description", got)
	}

	// The search goes to every device for both router versions, and
	// straight to the gateway.
	var group, direct int
	for _, p := range probes {
		msg := string(p.Data)
		if !strings.HasPrefix(msg, "M-SEARCH * HTTP/1.1\r\n") || !strings.Contains(msg, "MAN: \"ssdp:discover\"\r\n") || !strings.HasSuffix(msg, "\r\n\r\n") {
			t.Errorf("probe %q", msg)
		}
		switch p.To.String() {
		case "239.255.255.250:1900":
			group++
			if !strings.Contains(msg, "MX: 2\r\n") || !strings.Contains(msg, "HOST: 239.255.255.250:1900\r\n") {
				t.Errorf("group probe %q", msg)
			}
		case "192.168.1.1:1900":
			direct++
			if strings.Contains(msg, "MX:") || !strings.Contains(msg, "HOST: 192.168.1.1:1900\r\n") {
				t.Errorf("direct probe %q", msg)
			}
		default:
			t.Errorf("probe sent to %s", p.To)
		}
	}
	for _, st := range []string{"InternetGatewayDevice:1\r\n", "InternetGatewayDevice:2\r\n"} {
		n := 0
		for _, p := range probes {
			if strings.Contains(string(p.Data), "ST: urn:schemas-upnp-org:device:"+st) {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%d probes for %q, want 2", n, st)
		}
	}
	if group != 2 || direct != 2 {
		t.Errorf("%d group and %d direct probes", group, direct)
	}

	// Without a gateway, the first answer that works is taken.
	opt.Gateway = netip.Addr{}
	probes = nil
	r, err = Discover(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "Other Box" {
		t.Errorf("found %q, want the first answer", r.Name)
	}
	if len(probes) != 2 {
		t.Errorf("%d probes without a gateway, want 2", len(probes))
	}

	// A gateway that is not a home-network address is not searched.
	opt.Gateway = netip.MustParseAddr("203.0.113.1")
	if _, err := Discover(context.Background(), opt); err != nil {
		t.Fatal(err)
	}
	if len(probes) != 2 {
		t.Errorf("%d probes with an internet gateway, want 2", len(probes))
	}
}

func TestDiscoverSkipsWhatIsNoRouter(t *testing.T) {
	l := newLAN()
	l.handle("192.168.1.30:8200", serve(mediaServer))
	l.handle("192.168.1.1:5000", serve(pppIGD1))
	r, err := Discover(context.Background(), Options{
		Search: heard(nil,
			reply("192.168.1.30", "http://192.168.1.30:8200/rootDesc.xml"),
			reply("192.168.1.30", "http://192.168.1.30:8200/rootDesc.xml"),
			reply("192.168.1.1", "http://192.168.1.1:5000/igd.xml")),
		HTTP: l.client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.ServiceType != pppConn1 || r.Name != "DSL Box 7" {
		t.Errorf("found %+v", r)
	}
	if got := len(l.requests()); got != 2 {
		t.Errorf("%d requests, want one to each device", got)
	}
}

func TestDiscoverNothingAnswers(t *testing.T) {
	for name, answers := range map[string][]Answer{
		"silence":     nil,
		"no location": {{From: netip.MustParseAddr("192.168.1.1"), Data: []byte("HTTP/1.1 200 OK\r\nST: x\r\n\r\n")}},
		"not found":   {{From: netip.MustParseAddr("192.168.1.1"), Data: []byte("HTTP/1.1 404 Not Found\r\nLOCATION: http://192.168.1.1/\r\n\r\n")}},
		"notify":      {{From: netip.MustParseAddr("192.168.1.1"), Data: []byte("NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1/\r\n\r\n")}},
		"empty":       {{From: netip.MustParseAddr("192.168.1.1")}},
	} {
		_, err := Discover(context.Background(), Options{Search: heard(nil, answers...), HTTP: newLAN().client()})
		if !errors.Is(err, ErrNoRouter) {
			t.Errorf("%s: %v, want ErrNoRouter", name, err)
		}
	}

	failed := func(context.Context, []Probe, time.Duration) ([]Answer, error) {
		return nil, errors.New("network is unreachable")
	}
	_, err := Discover(context.Background(), Options{Search: failed})
	if err == nil || errors.Is(err, ErrNoRouter) || !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("a failed search gave %v", err)
	}
}

func TestDiscoverRefusesOtherAddresses(t *testing.T) {
	for _, c := range []struct{ name, from, location string }{
		{"internet address", "203.0.113.5", "http://203.0.113.5:5000/rootDesc.xml"},
		{"name", "192.168.1.1", "http://router.example:5000/rootDesc.xml"},
		{"name ending in an address", "192.168.1.1", "http://192.168.1.1.example:5000/rootDesc.xml"},
		{"https", "192.168.1.1", "https://192.168.1.1:5000/rootDesc.xml"},
		{"this computer", "127.0.0.1", "http://127.0.0.1:5000/rootDesc.xml"},
		{"link-local", "169.254.169.254", "http://169.254.169.254/latest/meta-data/"},
		{"shared address space", "100.64.0.1", "http://100.64.0.1:5000/rootDesc.xml"},
		{"another device", "192.168.1.50", "http://192.168.1.1:5000/rootDesc.xml"},
		{"user name", "192.168.1.1", "http://admin:admin@192.168.1.1:5000/rootDesc.xml"},
		{"IPv6", "192.168.1.1", "http://[fd00::1]:5000/rootDesc.xml"},
		{"address as one number", "192.168.1.1", "http://3232235777:5000/rootDesc.xml"},
		{"port 0", "192.168.1.1", "http://192.168.1.1:0/rootDesc.xml"},
		{"no host", "192.168.1.1", "http:///rootDesc.xml"},
		{"file", "192.168.1.1", "file:///etc/passwd"},
	} {
		l := newLAN()
		for _, h := range []string{"203.0.113.5:5000", "router.example:5000", "192.168.1.1.example:5000", "192.168.1.1:5000",
			"127.0.0.1:5000", "169.254.169.254", "100.64.0.1:5000", "[fd00::1]:5000", "3232235777:5000"} {
			l.handle(h, serve(nestedIGD2))
		}
		_, err := Discover(context.Background(), Options{Search: heard(nil, reply(c.from, c.location)), HTTP: l.client()})
		if err == nil || errors.Is(err, ErrNoRouter) {
			t.Errorf("%s: %v, want a refusal", c.name, err)
		}
		if got := l.requests(); len(got) != 0 {
			t.Errorf("%s: asked %q", c.name, got)
		}
	}
}

func TestHomeURL(t *testing.T) {
	for raw, want := range map[string]string{
		"http://192.168.1.1:5000/rootDesc.xml": "192.168.1.1:5000",
		"http://192.168.1.1/rootDesc.xml":      "192.168.1.1:80",
		"http://10.0.0.138:49152/desc.xml":     "10.0.0.138:49152",
		"http://172.16.0.1:080/x#frag":         "172.16.0.1:80",
		"HTTP://172.31.255.254:1/":             "172.31.255.254:1",
	} {
		_, at, err := homeURL(raw, false)
		if err != nil || at.String() != want {
			t.Errorf("%s: %v %v, want %s", raw, at, err, want)
		}
	}
	for _, raw := range []string{
		"http://172.32.0.1/", "http://8.8.8.8/", "http://0.0.0.0/", "http://255.255.255.255/",
		"http://239.255.255.250:1900/", "http://192.168.1.1:65536/", "http://192.168.1.1:x/",
		"http://0xc0a80101/", "http://192.168.01.1/", "//192.168.1.1/", "192.168.1.1:5000",
		"http://127.0.0.1/", "http://localhost/", "http://192.168.1.1:5000/" + strings.Repeat("a", maxURL),
	} {
		if _, _, err := homeURL(raw, false); err == nil {
			t.Errorf("%s was accepted", raw)
		}
	}
	if _, _, err := homeURL("http://127.0.0.1:5000/", true); err != nil {
		t.Errorf("loopback in tests: %v", err)
	}
}

func TestParseDescription(t *testing.T) {
	latin1 := strings.Replace(strings.Replace(pppIGD1, `encoding="utf-8"`, `encoding="ISO-8859-1"`, 1),
		"<friendlyName></friendlyName>", "<friendlyName>Box \xfc</friendlyName>", 1)
	for _, c := range []struct {
		name, location, body       string
		control, service, wantName string
	}{
		{"nested IGD 2", "http://192.168.1.1:5000/rootDesc.xml", nestedIGD2,
			"http://192.168.1.1:5000/ctl/IPConn", ipConn2, "Example Router"},
		{"PPP", "http://192.168.1.1:49000/igddesc.xml", pppIGD1,
			"http://192.168.1.1:49000/upnp/control/WANPPPConn1", pppConn1, "DSL Box 7"},
		{"base address, IP before PPP", "http://192.168.1.1:49000/igddesc.xml", urlBaseIGD,
			"http://192.168.1.1:49000/upnp/control/WANIPConn1", ipConn1, "Base Router"},
		{"base address without its slash", "http://192.168.1.1:49000/a/b/igd.xml",
			strings.Replace(urlBaseIGD, "49000/<", "49000<", 1),
			"http://192.168.1.1:49000/upnp/control/WANIPConn1", ipConn1, "Base Router"},
		{"relative to the description", "http://192.168.1.1:49000/igd/desc.xml",
			strings.Replace(urlBaseIGD, "<URLBase>http://192.168.1.1:49000/</URLBase>", "", 1),
			"http://192.168.1.1:49000/igd/upnp/control/WANIPConn1", ipConn1, "Base Router"},
		{"absolute control address", "http://192.168.1.1:5000/rootDesc.xml",
			strings.Replace(nestedIGD2, "<controlURL>/ctl/IPConn", "<controlURL>http://192.168.1.1:5000/ctl/IPConn", 1),
			"http://192.168.1.1:5000/ctl/IPConn", ipConn2, "Example Router"},
		{"name to clean", "http://192.168.1.1:5000/rootDesc.xml",
			strings.Replace(nestedIGD2, "Example Router", "\nExample\u202e\tRouter\u2066 ", 1),
			"http://192.168.1.1:5000/ctl/IPConn", ipConn2, "Example Router"},
		{"latin-1", "http://192.168.1.1:49000/igddesc.xml", latin1,
			"http://192.168.1.1:49000/upnp/control/WANPPPConn1", pppConn1, "Box ü"},
	} {
		loc, _ := url.Parse(c.location)
		r, err := parseDescription(loc, []byte(c.body), false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if r.ControlURL != c.control || r.ServiceType != c.service || r.Name != c.wantName || r.Location != c.location {
			t.Errorf("%s: got %+v", c.name, r)
		}
	}

	for _, c := range []struct{ name, body string }{
		{"base on another device", strings.Replace(urlBaseIGD, "http://192.168.1.1:49000/", "http://192.168.1.2:49000/", 1)},
		{"base on another port", strings.Replace(urlBaseIGD, "http://192.168.1.1:49000/", "http://192.168.1.1:80/", 1)},
		{"base on the internet", strings.Replace(urlBaseIGD, "http://192.168.1.1:49000/", "http://203.0.113.9:49000/", 1)},
		{"control on another device", strings.Replace(urlBaseIGD, "upnp/control/WANIPConn1", "http://192.168.1.9:49000/c", 1)},
		{"control by name", strings.Replace(urlBaseIGD, "upnp/control/WANIPConn1", "http://router.example:49000/c", 1)},
		{"no forwards to list", mediaServer},
		{"not XML", "<html><body>Sign in</body></html>"},
		{"unknown encoding", strings.Replace(pppIGD1, `encoding="utf-8"`, `encoding="koi8-r"`, 1)},
	} {
		loc, _ := url.Parse("http://192.168.1.1:49000/igddesc.xml")
		if r, err := parseDescription(loc, []byte(c.body), false); err == nil {
			t.Errorf("%s: accepted %+v", c.name, r)
		}
	}
}

// soapCall is one request the test router received, read without this
// package's own reader.
type soapCall struct {
	header           http.Header
	action           string // the SOAPAction header
	element, service string // the request element and its namespace
	names            []string
	values           map[string]string
	raw              string
	err              error
}

// spelled returns the header written exactly as name, which Header.Get does
// not tell apart from other spellings.
func spelled(h http.Header, name string) []string {
	for k, v := range h {
		if k == name {
			return v
		}
	}
	return nil
}

func soapAction(r *http.Request) string {
	if v := spelled(r.Header, "SOAPAction"); len(v) > 0 {
		return v[0]
	}
	return r.Header.Get("SOAPAction")
}

func readCall(r *http.Request) soapCall {
	raw, _ := io.ReadAll(r.Body)
	c := soapCall{header: r.Header, action: soapAction(r), raw: string(raw), values: map[string]string{}}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	depth, cur := 0, ""
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			c.err = err
			break
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			depth++
			switch depth {
			case 3:
				c.element, c.service = tk.Name.Local, tk.Name.Space
			case 4:
				cur = tk.Name.Local
				c.names = append(c.names, cur)
				c.values[cur] = ""
			}
		case xml.CharData:
			if depth == 4 {
				c.values[cur] += string(tk)
			}
		case xml.EndElement:
			depth--
		}
	}
	return c
}

func okResponse(service, action, inner string) string {
	return `<?xml version="1.0"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + action + `Response xmlns:u="` + service + `">` + inner + `</u:` + action + `Response></s:Body></s:Envelope>`
}

func faultResponse(code int, desc string) string {
	return `<?xml version="1.0"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		"<s:Body>\n<s:Fault>\n<faultcode>s:Client</faultcode>\n<faultstring>UPnPError</faultstring>\n<detail>\n" +
		`<UPnPError xmlns="urn:schemas-upnp-org:control-1-0">` + "\n<errorCode>" + strconv.Itoa(code) +
		"</errorCode>\n<errorDescription>" + desc + "</errorDescription>\n</UPnPError>\n</detail>\n</s:Fault>\n</s:Body></s:Envelope>"
}

func entry(remote, external, protocol, internal, client, enabled, desc, lease string) string {
	return "<NewRemoteHost>" + remote + "</NewRemoteHost>\n" +
		"<NewExternalPort>" + external + "</NewExternalPort>\n" +
		"<NewProtocol>" + protocol + "</NewProtocol>\n" +
		"<NewInternalPort>" + internal + "</NewInternalPort>\n" +
		"<NewInternalClient>" + client + "</NewInternalClient>\n" +
		"<NewEnabled>" + enabled + "</NewEnabled>\n" +
		"<NewPortMappingDescription>" + desc + "</NewPortMappingDescription>\n" +
		"<NewLeaseDuration>" + lease + "</NewLeaseDuration>\n"
}

// igd is a router's connection service: it lists entries and then ends the
// list with fault 713, unless answer says otherwise. It notes every request.
type igd struct {
	service string
	entries []string
	answer  func(index int, c soapCall) (int, string)

	mu    sync.Mutex
	calls []soapCall
}

func (g *igd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := readCall(r)
	g.mu.Lock()
	g.calls = append(g.calls, c)
	g.mu.Unlock()
	status, body := g.reply(c)
	if status >= 300 && status < 400 {
		w.Header().Set("Location", body)
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func (g *igd) reply(c soapCall) (int, string) {
	index := -1
	if c.element == "GetGenericPortMappingEntry" {
		index, _ = strconv.Atoi(c.values["NewPortMappingIndex"])
	}
	if g.answer != nil {
		return g.answer(index, c)
	}
	switch c.element {
	case "GetGenericPortMappingEntry":
		if index < len(g.entries) {
			return http.StatusOK, okResponse(g.service, c.element, g.entries[index])
		}
		return http.StatusInternalServerError, faultResponse(713, "SpecifiedArrayIndexInvalid")
	case "DeletePortMapping", "AddPortMapping":
		return http.StatusOK, okResponse(g.service, c.element, "")
	}
	return http.StatusInternalServerError, faultResponse(401, "Invalid Action")
}

func (g *igd) requests() []soapCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]soapCall(nil), g.calls...)
}

// onLAN is a router on the test network whose service is g.
func onLAN(g *igd) (*Router, *lan) {
	l := newLAN()
	l.handle("192.168.1.1:5000", g)
	return &Router{
		Location:    "http://192.168.1.1:5000/rootDesc.xml",
		ControlURL:  "http://192.168.1.1:5000/ctl/IPConn",
		ServiceType: g.service,
		client:      safeClient(l.client()),
	}, l
}

func TestForwards(t *testing.T) {
	long := strings.Repeat("é", 250)
	g := &igd{service: ipConn2, entries: []string{
		entry("", "8080", "TCP", "80", "192.168.1.20", "1", "camera", "0"),
		entry("", "1234", "ICMP", "1234", "192.168.1.21", "1", "bad protocol", "0"),
		entry("", "70000", "TCP", "80", "192.168.1.22", "1", "bad port", "0"),
		entry("203.0.113.7", "3074", "udp", "3074", "192.168.1.30", "0", "game\u202e console\tbox &amp; more", "3600"),
		entry("", "51413", "TCP", "51413", "192.168.1.40", "true", long, "junk"),
	}}
	r, _ := onLAN(g)
	got, skipped, err := r.Forwards(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Forward{
		{ExternalPort: 8080, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 80, Description: "camera", Enabled: true},
		{RemoteHost: "203.0.113.7", ExternalPort: 3074, Protocol: "UDP", InternalClient: "192.168.1.30", InternalPort: 3074,
			Description: "game console box & more", LeaseSeconds: 3600},
		{ExternalPort: 51413, Protocol: "TCP", InternalClient: "192.168.1.40", InternalPort: 51413, Description: strings.Repeat("é", 200), Enabled: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d forwards: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("forward %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if skipped != 2 {
		t.Errorf("skipped %d, want 2", skipped)
	}
	if n := utf8.RuneCountInString(got[2].Description); n != maxText {
		t.Errorf("a long description kept %d characters", n)
	}

	calls := g.requests()
	if len(calls) != 6 {
		t.Fatalf("%d requests, want 6 (five entries and the end)", len(calls))
	}
	for i, c := range calls {
		if c.err != nil {
			t.Errorf("request %d is not well-formed: %v", i, c.err)
		}
		if c.action != `"`+ipConn2+`#GetGenericPortMappingEntry"` || c.element != "GetGenericPortMappingEntry" || c.service != ipConn2 {
			t.Errorf("request %d: %q %q %q", i, c.action, c.element, c.service)
		}
		if len(c.names) != 1 || c.values["NewPortMappingIndex"] != strconv.Itoa(i) {
			t.Errorf("request %d asks for %v", i, c.values)
		}
	}
}

func TestForwardsEnds(t *testing.T) {
	one := entry("", "8080", "TCP", "80", "192.168.1.20", "1", "camera", "0")
	two := entry("", "8443", "TCP", "443", "192.168.1.20", "1", "camera", "0")
	for _, c := range []struct {
		name    string
		answer  func(int, soapCall) (int, string)
		want    int
		calls   int
		failed  bool
		fault   int
		message string
	}{
		{name: "empty list", calls: 1, answer: func(int, soapCall) (int, string) {
			return 500, faultResponse(713, "SpecifiedArrayIndexInvalid")
		}},
		{name: "empty list with 714", calls: 1, answer: func(int, soapCall) (int, string) {
			return 500, faultResponse(714, "NoSuchEntryInArray")
		}},
		{name: "refused at once", calls: 1, failed: true, fault: 501, message: "the request failed on the router", answer: func(int, soapCall) (int, string) {
			return 500, faultResponse(501, "ActionFailed")
		}},
		{name: "ends with another fault", want: 2, calls: 3, answer: func(i int, c soapCall) (int, string) {
			if i < 2 {
				return 200, okResponse(ipConn2, c.element, []string{one, two}[i])
			}
			return 500, faultResponse(402, "Invalid Args")
		}},
		{name: "repeats the last entry", want: 2, calls: 3, answer: func(i int, c soapCall) (int, string) {
			if i == 0 {
				return 200, okResponse(ipConn2, c.element, one)
			}
			return 200, okResponse(ipConn2, c.element, two)
		}},
		{name: "stops answering", want: 1, calls: 2, failed: true, message: "may be incomplete", answer: func(i int, c soapCall) (int, string) {
			if i == 0 {
				return 200, okResponse(ipConn2, c.element, one)
			}
			return 503, "busy"
		}},
		{name: "not a router", calls: 1, failed: true, message: "HTTP 404", answer: func(int, soapCall) (int, string) {
			return 404, "<html>not here</html>"
		}},
		{name: "unreadable answer", calls: 1, failed: true, message: "could not be read", answer: func(int, soapCall) (int, string) {
			return 200, "<html>sign in first</html>"
		}},
		{name: "never ends", want: maxIndex, calls: maxIndex, failed: true, message: "more than 256", answer: func(i int, c soapCall) (int, string) {
			return 200, okResponse(ipConn2, c.element, entry("", strconv.Itoa(i+1), "TCP", "80", "192.168.1.20", "1", "x", "0"))
		}},
	} {
		g := &igd{service: ipConn2, answer: c.answer}
		r, _ := onLAN(g)
		got, _, err := r.Forwards(context.Background())
		if len(got) != c.want || len(g.requests()) != c.calls || (err != nil) != c.failed {
			t.Errorf("%s: %d forwards in %d requests, %v", c.name, len(got), len(g.requests()), err)
		}
		if err != nil && !strings.Contains(err.Error(), c.message) {
			t.Errorf("%s: %v, want it to say %q", c.name, err, c.message)
		}
		var f *Fault
		if errors.As(err, &f) != (c.fault != 0) || c.fault != 0 && f.Code != c.fault {
			t.Errorf("%s: %v, want fault %d", c.name, err, c.fault)
		}
	}
}

// The whole way over real HTTP, on this computer's own address, which only
// this package's tests may use.
func TestForwardsOverHTTP(t *testing.T) {
	g := &igd{service: ipConn2, entries: []string{entry("", "8080", "TCP", "80", "192.168.1.20", "1", "camera", "0")}}
	mux := http.NewServeMux()
	mux.Handle("/rootDesc.xml", serve(nestedIGD2))
	mux.Handle("/ctl/IPConn", g)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	at := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))

	opt := Options{
		Search: heard(nil, reply(at.Addr().String(), srv.URL+"/rootDesc.xml")),
		HTTP:   srv.Client(),
	}
	if _, err := Discover(context.Background(), opt); err == nil {
		t.Fatal("this computer's own address was accepted outside the tests' option")
	}
	if n := len(g.requests()); n != 0 {
		t.Fatalf("%d requests to a refused address", n)
	}

	opt.loopback = true
	r, err := Discover(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if r.ControlURL != srv.URL+"/ctl/IPConn" {
		t.Errorf("control %s", r.ControlURL)
	}
	got, skipped, err := r.Forwards(context.Background())
	if err != nil || skipped != 0 || len(got) != 1 || got[0].ExternalPort != 8080 {
		t.Fatalf("%+v %d %v", got, skipped, err)
	}
	if err := r.Close(context.Background(), got[0]); err != nil {
		t.Fatal(err)
	}
	if err := r.Reopen(context.Background(), got[0]); err != nil {
		t.Fatal(err)
	}
	calls := g.requests()
	if len(calls) != 4 || calls[2].element != "DeletePortMapping" || calls[3].element != "AddPortMapping" {
		t.Errorf("requests %d", len(calls))
	}
	if ct := calls[2].header.Get("Content-Type"); ct != `text/xml; charset="utf-8"` {
		t.Errorf("Content-Type %q", ct)
	}
}

func TestOversizedAnswersAreRefused(t *testing.T) {
	l := newLAN()
	padding := "<!--" + strings.Repeat("x", maxDescription) + "-->"
	l.handle("192.168.1.1:5000", serve(strings.Replace(nestedIGD2, "<root", padding+"<root", 1)))
	_, err := Discover(context.Background(), Options{
		Search: heard(nil, reply("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")),
		HTTP:   l.client(),
	})
	if !errors.Is(err, errTooLarge) {
		t.Errorf("a description over 64 KiB gave %v", err)
	}

	// The same over real HTTP, where the length is said before the body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(maxSOAP+1))
		io.WriteString(w, strings.Repeat(" ", maxSOAP+1))
	}))
	defer srv.Close()
	r := &Router{Location: srv.URL + "/rootDesc.xml", ControlURL: srv.URL + "/ctl", ServiceType: ipConn1, client: safeClient(srv.Client()), loopback: true}
	if _, _, err := r.Forwards(context.Background()); !errors.Is(err, errTooLarge) {
		t.Errorf("an answer over 16 KiB gave %v", err)
	}

	big := strings.Repeat("y", maxSOAP)
	g := &igd{service: ipConn2, answer: func(_ int, c soapCall) (int, string) {
		return 200, okResponse(ipConn2, c.element, entry("", "8080", "TCP", "80", "192.168.1.20", "1", big, "0"))
	}}
	r, _ = onLAN(g)
	if _, _, err := r.Forwards(context.Background()); !errors.Is(err, errTooLarge) {
		t.Errorf("a long entry gave %v", err)
	}
}

func TestRedirectsAreRefused(t *testing.T) {
	l := newLAN()
	mux := http.NewServeMux()
	mux.Handle("/real.xml", serve(nestedIGD2))
	mux.Handle("/rootDesc.xml", http.RedirectHandler("http://192.168.1.1:5000/real.xml", http.StatusFound))
	l.handle("192.168.1.1:5000", mux)
	_, err := Discover(context.Background(), Options{
		Search: heard(nil, reply("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")),
		HTTP:   l.client(),
	})
	if !errors.Is(err, errRedirect) {
		t.Errorf("a redirected description gave %v", err)
	}
	if got := l.requests(); len(got) != 1 {
		t.Errorf("asked %q, want the first address only", got)
	}

	// A client brought in from outside does not follow one either.
	g := &igd{service: ipConn2, answer: func(int, soapCall) (int, string) {
		return http.StatusTemporaryRedirect, "http://192.168.1.1:5000/elsewhere"
	}}
	r, l2 := onLAN(g)
	follows := l2.client()
	follows.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	r.client = safeClient(follows)
	if _, _, err := r.Forwards(context.Background()); !errors.Is(err, errRedirect) {
		t.Errorf("a redirected request gave %v", err)
	}
	if n := len(g.requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

func TestClose(t *testing.T) {
	g := &igd{service: ipConn2}
	r, l := onLAN(g)
	f := Forward{ExternalPort: 8080, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 80, Description: "camera", Enabled: true}
	if err := r.Close(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	calls := g.requests()
	if len(calls) != 1 {
		t.Fatalf("%d requests", len(calls))
	}
	c := calls[0]
	if got := l.requests()[0]; got != "POST http://192.168.1.1:5000/ctl/IPConn" {
		t.Errorf("sent %s", got)
	}
	// Sent in the spelling some routers insist on.
	if v := spelled(c.header, "SOAPAction"); len(v) != 1 || v[0] != `"`+ipConn2+`#DeletePortMapping"` {
		t.Errorf("SOAPAction %q", v)
	}
	if ct := c.header.Get("Content-Type"); ct != `text/xml; charset="utf-8"` {
		t.Errorf("Content-Type %q", ct)
	}
	if c.err != nil || c.element != "DeletePortMapping" || c.service != ipConn2 {
		t.Errorf("request %q %q %v", c.element, c.service, c.err)
	}
	if strings.Join(c.names, " ") != "NewRemoteHost NewExternalPort NewProtocol" ||
		c.values["NewRemoteHost"] != "" || c.values["NewExternalPort"] != "8080" || c.values["NewProtocol"] != "TCP" {
		t.Errorf("arguments %v %v", c.names, c.values)
	}

	// The router's no comes back as a Fault, in plain words.
	g.answer = func(int, soapCall) (int, string) { return 500, faultResponse(714, "NoSuchEntryInArray") }
	err := r.Close(context.Background(), f)
	var fault *Fault
	if !errors.As(err, &fault) || fault.Code != 714 || fault.Description != "NoSuchEntryInArray" || !strings.Contains(err.Error(), "no such forward") {
		t.Errorf("a missing forward gave %v", err)
	}
}

func TestReopenEscapes(t *testing.T) {
	g := &igd{service: ipConn1}
	r, _ := onLAN(g)
	f := Forward{
		RemoteHost:     "<&>",
		ExternalPort:   8080,
		Protocol:       "UDP",
		InternalClient: "192.168.1.20",
		InternalPort:   80,
		Description:    `cam <b>one</b> & "two"`,
		Enabled:        false,
		LeaseSeconds:   3600,
	}
	if err := r.Reopen(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	c := g.requests()[0]
	if c.err != nil {
		t.Fatalf("request is not well-formed: %v\n%s", c.err, c.raw)
	}
	if c.action != `"`+ipConn1+`#AddPortMapping"` || c.element != "AddPortMapping" || c.service != ipConn1 {
		t.Errorf("request %q %q %q", c.action, c.element, c.service)
	}
	for _, s := range []string{"<&>", "<b>", "& "} {
		if strings.Contains(c.raw, s) {
			t.Errorf("%q went out unescaped:\n%s", s, c.raw)
		}
	}
	for _, s := range []string{"<NewRemoteHost>&lt;&amp;&gt;</NewRemoteHost>", "cam &lt;b&gt;one&lt;/b&gt; &amp; &#34;two&#34;"} {
		if !strings.Contains(c.raw, s) {
			t.Errorf("%q is not in:\n%s", s, c.raw)
		}
	}
	want := map[string]string{
		"NewRemoteHost":             "<&>",
		"NewExternalPort":           "8080",
		"NewProtocol":               "UDP",
		"NewInternalPort":           "80",
		"NewInternalClient":         "192.168.1.20",
		"NewEnabled":                "0",
		"NewPortMappingDescription": `cam <b>one</b> & "two"`,
		"NewLeaseDuration":          "3600",
	}
	if strings.Join(c.names, " ") != "NewRemoteHost NewExternalPort NewProtocol NewInternalPort NewInternalClient NewEnabled NewPortMappingDescription NewLeaseDuration" {
		t.Errorf("arguments in the order %v", c.names)
	}
	for k, v := range want {
		if c.values[k] != v {
			t.Errorf("%s = %q, want %q", k, c.values[k], v)
		}
	}
}

func TestRefusedBeforeSending(t *testing.T) {
	good := Forward{ExternalPort: 8080, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 80, Description: "camera", Enabled: true}
	change := func(edit func(*Forward)) Forward {
		f := good
		edit(&f)
		return f
	}
	forwards := map[string]Forward{
		"port 0":                change(func(f *Forward) { f.ExternalPort = 0 }),
		"port 65536":            change(func(f *Forward) { f.ExternalPort = 65536 }),
		"lower-case protocol":   change(func(f *Forward) { f.Protocol = "tcp" }),
		"another protocol":      change(func(f *Forward) { f.Protocol = "ICMP" }),
		"control in the host":   change(func(f *Forward) { f.RemoteHost = "203.0.113.7\x00" }),
		"long remote host":      change(func(f *Forward) { f.RemoteHost = strings.Repeat("1", maxText+1) }),
		"invalid text":          change(func(f *Forward) { f.RemoteHost = "\xff" }),
		"home computer by name": change(func(f *Forward) { f.InternalClient = "desk.example" }),
		"no home computer":      change(func(f *Forward) { f.InternalClient = "0.0.0.0" }),
		"IPv6 home computer":    change(func(f *Forward) { f.InternalClient = "fd00::20" }),
		"home port 0":           change(func(f *Forward) { f.InternalPort = 0 }),
		"line break":            change(func(f *Forward) { f.Description = "camera\nsecond line" }),
		"turned text":           change(func(f *Forward) { f.Description = "camera\u202e" }),
		"long description":      change(func(f *Forward) { f.Description = strings.Repeat("d", maxText+1) }),
		"negative lease":        change(func(f *Forward) { f.LeaseSeconds = -1 }),
	}
	closeToo := map[string]bool{"port 0": true, "port 65536": true, "lower-case protocol": true, "another protocol": true,
		"control in the host": true, "long remote host": true, "invalid text": true}
	for name, f := range forwards {
		g := &igd{service: ipConn2}
		r, l := onLAN(g)
		if err := r.Reopen(context.Background(), f); err == nil {
			t.Errorf("reopen with %s was sent", name)
		}
		if closeToo[name] {
			if err := r.Close(context.Background(), f); err == nil {
				t.Errorf("close with %s was sent", name)
			}
		}
		if got := l.requests(); len(got) != 0 {
			t.Errorf("%s: asked %q", name, got)
		}
	}

	routers := map[string]func(*Router){
		"control on another device": func(r *Router) { r.ControlURL = "http://192.168.1.2:5000/ctl/IPConn" },
		"control on another port":   func(r *Router) { r.ControlURL = "http://192.168.1.1:5001/ctl/IPConn" },
		"control by name":           func(r *Router) { r.ControlURL = "http://router.example:5000/ctl/IPConn" },
		"router on the internet": func(r *Router) {
			r.Location, r.ControlURL = "http://203.0.113.1:5000/rootDesc.xml", "http://203.0.113.1:5000/ctl/IPConn"
		},
		"router on this computer": func(r *Router) {
			r.Location, r.ControlURL = "http://127.0.0.1:5000/rootDesc.xml", "http://127.0.0.1:5000/ctl/IPConn"
		},
		"unknown service": func(r *Router) { r.ServiceType = "urn:schemas-upnp-org:service:ContentDirectory:1" },
		"empty":           func(r *Router) { *r = Router{} },
	}
	for name, edit := range routers {
		g := &igd{service: ipConn2}
		r, l := onLAN(g)
		for _, h := range []string{"192.168.1.2:5000", "192.168.1.1:5001", "router.example:5000", "203.0.113.1:5000", "127.0.0.1:5000"} {
			l.handle(h, g)
		}
		edit(r)
		if err := r.Close(context.Background(), good); err == nil {
			t.Errorf("close on %s was sent", name)
		}
		if err := r.Reopen(context.Background(), good); err == nil {
			t.Errorf("reopen on %s was sent", name)
		}
		if _, _, err := r.Forwards(context.Background()); err == nil {
			t.Errorf("forwards on %s was asked", name)
		}
		if got := l.requests(); len(got) != 0 {
			t.Errorf("%s: asked %q", name, got)
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"  camera  ":               "camera",
		"line\none\r\ttwo":         "line one  two",
		"bell\x07 and \x1b[31mred": "bell and [31mred",
		"evil\u202egnp.exe":        "evilgnp.exe",
		"bad \xff byte":            "bad  byte",
		"\u0085next line":          "next line",
		strings.Repeat("ab", 150):  strings.Repeat("ab", 100),
		"":                         "",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseAnswer(t *testing.T) {
	for data, want := range map[string]string{
		"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n": "http://192.168.1.1:5000/rootDesc.xml",
		"HTTP/1.1 200 OK\nlocation:http://192.168.1.1/d.xml  \n\n":                  "http://192.168.1.1/d.xml",
		"HTTP/1.0 200 OK\r\nST: x\r\nLocation : http://10.0.0.1:1900/igd.xml\r\n":   "http://10.0.0.1:1900/igd.xml",
		"HTTP/1.1 200 OK\r\n\r\nLOCATION: http://192.168.1.1/after-the-end\r\n":     "",
		"HTTP/1.1 500 Error\r\nLOCATION: http://192.168.1.1/\r\n\r\n":               "",
		"M-SEARCH * HTTP/1.1\r\nLOCATION: http://192.168.1.1/\r\n\r\n":              "",
		"HTTP/1.1 200 OK\r\nLOCATION:\r\n\r\n":                                      "",
		"":                                                                          "",
	} {
		got, ok := parseAnswer([]byte(data))
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", data, got, ok, want)
		}
	}
}

// The real search, sent to a stand-in router on this computer's own address
// so that nothing goes out on the network.
func TestSearchNetworkOnThisComputer(t *testing.T) {
	responder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no UDP on this computer's own address: %v", err)
	}
	defer responder.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := responder.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if strings.HasPrefix(string(buf[:n]), "M-SEARCH * HTTP/1.1\r\n") {
				responder.WriteToUDPAddrPort([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n"), from)
			}
		}
	}()
	to := responder.LocalAddr().(*net.UDPAddr).AddrPort()
	probes := []Probe{{To: to, Data: searchMessage(to.String(), searchTargets[0], false)}}

	start := time.Now()
	answers, err := searchNetwork(context.Background(), probes, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(answers) != 1 || answers[0].From != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("answers %+v", answers)
	}
	if loc, _ := parseAnswer(answers[0].Data); loc != "http://192.168.1.1:5000/rootDesc.xml" {
		t.Errorf("location %q", loc)
	}
	if waited := time.Since(start); waited < 400*time.Millisecond {
		t.Errorf("stopped listening after %s", waited)
	}

	// Cancelling ends the wait at once.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	answers, err = searchNetwork(ctx, probes, 10*time.Second)
	if !errors.Is(err, context.Canceled) || len(answers) != 1 || time.Since(start) > 5*time.Second {
		t.Errorf("cancelled search: %d answers, %v after %s", len(answers), err, time.Since(start))
	}
}

func TestFaultWords(t *testing.T) {
	for _, c := range []struct {
		f    Fault
		want string
	}{
		{Fault{Code: 718, Description: "ConflictInMappingEntry"}, "the router said no: that port is already forwarded to another computer (error 718)"},
		{Fault{Code: 899, Description: "Odd"}, `the router said no: "Odd" (error 899)`},
		{Fault{}, "the router said no (error 0)"},
	} {
		if got := c.f.Error(); got != c.want {
			t.Errorf("%+v: %q", c.f, got)
		}
	}
}

package upnp

import (
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// Whatever a device sends as a description, reading it does not fail badly,
// and a control address it yields is always on the device that was asked.
func FuzzDescription(f *testing.F) {
	for _, s := range []string{nestedIGD2, pppIGD1, urlBaseIGD, mediaServer, "", "<root><device>", "<root><URLBase>http://203.0.113.1/</URLBase></root>"} {
		f.Add([]byte(s))
	}
	loc, _ := url.Parse("http://192.168.1.1:5000/rootDesc.xml")
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseDescription(loc, data, false)
		if err != nil {
			return
		}
		if !strings.HasPrefix(r.ControlURL, "http://192.168.1.1:5000/") {
			t.Fatalf("control address %q", r.ControlURL)
		}
		if serviceRank(r.ServiceType) < 0 || !utf8.ValidString(r.Name) || utf8.RuneCountInString(r.Name) > maxText {
			t.Fatalf("router %+v", r)
		}
	})
}

// Whatever a router answers, reading it does not fail badly, and what comes
// out of it is fit to show.
func FuzzEnvelope(f *testing.F) {
	f.Add([]byte(okResponse(ipConn2, "GetGenericPortMappingEntry", entry("", "8080", "TCP", "80", "192.168.1.20", "1", "camera", "0"))))
	f.Add([]byte(faultResponse(713, "SpecifiedArrayIndexInvalid")))
	f.Add([]byte("<s:Envelope><s:Body></s:Body></s:Envelope>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		name, fields, err := parseEnvelope(data)
		if err != nil {
			return
		}
		if name == "Fault" {
			if fault := faultFrom(fields); utf8.RuneCountInString(fault.Description) > maxText {
				t.Fatalf("fault %+v", fault)
			}
			return
		}
		if fwd, ok := forwardFrom(fields); ok {
			if fwd.ExternalPort < 1 || fwd.ExternalPort > 65535 || fwd.Protocol != "TCP" && fwd.Protocol != "UDP" {
				t.Fatalf("forward %+v", fwd)
			}
			for _, s := range []string{fwd.RemoteHost, fwd.InternalClient, fwd.Description} {
				if fitText("text", s) != nil {
					t.Fatalf("unclean %q", s)
				}
			}
		}
	})
}

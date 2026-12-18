package upnp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Fault is an error the router gave back for one request, such as 714 when
// the forward to close is no longer there.
type Fault struct {
	// Code is the router's UPnP error number, or 0 when it gave none.
	Code int
	// Description is the router's own word for it, cleaned.
	Description string
}

func (f *Fault) Error() string {
	if plain, ok := faultWords[f.Code]; ok {
		return fmt.Sprintf("the router said no: %s (error %d)", plain, f.Code)
	}
	if f.Description != "" {
		return fmt.Sprintf("the router said no: %q (error %d)", f.Description, f.Code)
	}
	return fmt.Sprintf("the router said no (error %d)", f.Code)
}

// faultWords says the common UPnP errors in plain words.
var faultWords = map[int]string{
	401: "it does not know that request",
	402: "it did not accept what was sent with the request",
	501: "the request failed on the router",
	606: "it does not allow that over UPnP",
	713: "there is no entry at that place in the list",
	714: "there is no such forward",
	718: "that port is already forwarded to another computer",
	724: "it only forwards a port to the same port number at home",
	725: "it only accepts forwards that never end by themselves",
	726: "it only accepts forwards open to any internet address",
	727: "it only accepts forwards on any port",
	728: "it has no room for another forward",
	729: "another program on the router holds that port",
}

// Forwards asks the router for its forwards, one entry at a time, up to 256
// of them. Reading changes nothing on the router.
//
// Entries with a port outside 1-65535 or a protocol other than TCP and UDP
// are left out and counted in skipped. When the router stops answering part
// way, Forwards returns what it read so far together with an error that
// says the list may be incomplete.
func (r *Router) Forwards(ctx context.Context) (forwards []Forward, skipped int, err error) {
	if _, err := r.endpoint(); err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	for i := 0; i < maxIndex; i++ {
		if err := ctx.Err(); err != nil {
			return forwards, skipped, err
		}
		fields, err := r.call(ctx, "GetGenericPortMappingEntry", []arg{{"NewPortMappingIndex", strconv.Itoa(i)}})
		if err != nil {
			var f *Fault
			if errors.As(err, &f) && (f.Code == 713 || f.Code == 714 || i > 0) {
				// The usual end of the list. Some routers end it
				// with another error.
				return forwards, skipped, nil
			}
			if i == 0 {
				return nil, 0, err
			}
			return forwards, skipped, fmt.Errorf("the router stopped answering part way through its list, so the list may be incomplete: %w", err)
		}
		f, ok := forwardFrom(fields)
		if !ok {
			skipped++
			continue
		}
		key := f.RemoteHost + "|" + strconv.Itoa(f.ExternalPort) + "|" + f.Protocol
		if seen[key] {
			// Some routers repeat the last entry instead of ending
			// the list.
			return forwards, skipped, nil
		}
		seen[key] = true
		forwards = append(forwards, f)
	}
	return forwards, skipped, fmt.Errorf("the router lists more than %d forwards; only the first %d were read", maxIndex, maxIndex)
}

// forwardFrom turns one answer into a Forward. It says false when the ports
// or the protocol are not usable.
func forwardFrom(fields map[string]string) (Forward, bool) {
	protocol := strings.ToUpper(strings.TrimSpace(fields["NewProtocol"]))
	external, ok1 := portNumber(fields["NewExternalPort"])
	internal, ok2 := portNumber(fields["NewInternalPort"])
	if protocol != "TCP" && protocol != "UDP" || !ok1 || !ok2 {
		return Forward{}, false
	}
	lease := 0
	if n, err := strconv.ParseUint(strings.TrimSpace(fields["NewLeaseDuration"]), 10, 32); err == nil && n <= math.MaxInt32 {
		lease = int(n)
	}
	enabled := true // when unclear, say it is on: that is the side to err on
	switch strings.ToLower(strings.TrimSpace(fields["NewEnabled"])) {
	case "0", "false", "no":
		enabled = false
	}
	return Forward{
		RemoteHost:     clean(fields["NewRemoteHost"]),
		ExternalPort:   external,
		Protocol:       protocol,
		InternalClient: clean(fields["NewInternalClient"]),
		InternalPort:   internal,
		Description:    clean(fields["NewPortMappingDescription"]),
		Enabled:        enabled,
		LeaseSeconds:   lease,
	}, true
}

func portNumber(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil && n >= 1 && n <= 65535
}

// Close asks the router to remove one forward. It changes the router, so it
// is only called when the owner presses the button for that forward.
// Reopen with the same Forward puts it back.
func (r *Router) Close(ctx context.Context, f Forward) error {
	if err := checkKey(f); err != nil {
		return err
	}
	_, err := r.call(ctx, "DeletePortMapping", []arg{
		{"NewRemoteHost", f.RemoteHost},
		{"NewExternalPort", strconv.Itoa(f.ExternalPort)},
		{"NewProtocol", f.Protocol},
	})
	return err
}

// Reopen asks the router to add the forward f again, as Forwards read it.
// It is the undo for Close, and like Close it is only called when the owner
// presses the button.
func (r *Router) Reopen(ctx context.Context, f Forward) error {
	if err := checkKey(f); err != nil {
		return err
	}
	if f.InternalPort < 1 || f.InternalPort > 65535 {
		return fmt.Errorf("the port at home, %d, is not a port", f.InternalPort)
	}
	client, err := netip.ParseAddr(f.InternalClient)
	if err != nil || !client.Is4() || client.IsUnspecified() || client.IsMulticast() {
		return fmt.Errorf("%q is not the address of a computer at home", clean(f.InternalClient))
	}
	if err := fitText("description", f.Description); err != nil {
		return err
	}
	if f.LeaseSeconds < 0 || int64(f.LeaseSeconds) > math.MaxUint32 {
		return fmt.Errorf("the time left, %d seconds, is not a time a router takes", f.LeaseSeconds)
	}
	enabled := "0"
	if f.Enabled {
		enabled = "1"
	}
	_, err = r.call(ctx, "AddPortMapping", []arg{
		{"NewRemoteHost", f.RemoteHost},
		{"NewExternalPort", strconv.Itoa(f.ExternalPort)},
		{"NewProtocol", f.Protocol},
		{"NewInternalPort", strconv.Itoa(f.InternalPort)},
		{"NewInternalClient", client.String()},
		{"NewEnabled", enabled},
		{"NewPortMappingDescription", f.Description},
		{"NewLeaseDuration", strconv.Itoa(f.LeaseSeconds)},
	})
	return err
}

// checkKey checks the three things that name a forward on the router.
func checkKey(f Forward) error {
	if f.ExternalPort < 1 || f.ExternalPort > 65535 {
		return fmt.Errorf("the internet port, %d, is not a port", f.ExternalPort)
	}
	if f.Protocol != "TCP" && f.Protocol != "UDP" {
		return fmt.Errorf("the protocol %q is neither TCP nor UDP", clean(f.Protocol))
	}
	return fitText("internet address the forward is limited to", f.RemoteHost)
}

// endpoint checks the router's addresses again before anything is sent:
// they may have been saved and read back since Discover.
func (r *Router) endpoint() (*url.URL, error) {
	if serviceRank(r.ServiceType) < 0 {
		return nil, fmt.Errorf("whitehat does not know the router service %q", clean(r.ServiceType))
	}
	_, home, err := homeURL(r.Location, r.loopback)
	if err != nil {
		return nil, fmt.Errorf("the router's address: %w", err)
	}
	ctl, at, err := homeURL(r.ControlURL, r.loopback)
	if err != nil {
		return nil, fmt.Errorf("the router's control address: %w", err)
	}
	if at != home {
		return nil, fmt.Errorf("the router's control address is on %s, not on %s where its description was read, so whitehat does not use it", at, home)
	}
	return ctl, nil
}

func (r *Router) httpClient() *http.Client {
	if r.client != nil {
		return r.client
	}
	return safeClient(nil)
}

type arg struct{ name, value string }

// call sends one request to the router's connection service and returns
// the fields of its answer.
func (r *Router) call(ctx context.Context, action string, args []arg) (map[string]string, error) {
	ctl, err := r.endpoint()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, ctl.String(), bytes.NewReader(envelope(r.ServiceType, action, args)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	// Set as written: some routers only know the header in this spelling.
	req.Header["SOAPAction"] = []string{`"` + r.ServiceType + "#" + action + `"`}
	status, data, err := fetch(ctx, r.httpClient(), req, maxSOAP)
	if err != nil {
		return nil, err
	}
	name, fields, perr := parseEnvelope(data)
	switch {
	case perr == nil && name == "Fault":
		return nil, faultFrom(fields)
	case status == http.StatusOK && perr == nil && strings.EqualFold(name, action+"Response"):
		return fields, nil
	case status == http.StatusOK:
		return nil, fmt.Errorf("the router's answer to %s could not be read", action)
	}
	return nil, fmt.Errorf("the router answered %s with HTTP %d", action, status)
}

// envelope writes one SOAP request. The action and the argument names come
// from this package; every value is escaped.
func envelope(serviceType, action string, args []arg) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\r\n")
	b.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	b.WriteString(`<u:` + action + ` xmlns:u="`)
	xml.EscapeText(&b, []byte(serviceType))
	b.WriteString(`">`)
	for _, a := range args {
		b.WriteString("<" + a.name + ">")
		xml.EscapeText(&b, []byte(a.value))
		b.WriteString("</" + a.name + ">")
	}
	b.WriteString(`</u:` + action + `></s:Body></s:Envelope>` + "\r\n")
	return b.Bytes()
}

// parseEnvelope finds the first element in a SOAP body and returns its local
// name with the text of every innermost element under it, by local name.
// The first of each name counts.
func parseEnvelope(data []byte) (string, map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = charsetReader
	depth, body, top := 0, -1, -1
	name := ""
	fields := map[string]string{}
	leaf := ""
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case body < 0 && t.Name.Local == "Body":
				body = depth
			case body >= 0 && top < 0 && depth == body+1:
				top, name = depth, t.Name.Local
			case top >= 0 && depth > top:
				leaf = t.Name.Local
				text.Reset()
			}
		case xml.CharData:
			if leaf != "" && text.Len() < maxSOAP {
				text.Write(t)
			}
		case xml.EndElement:
			if leaf != "" && t.Name.Local == leaf {
				if _, ok := fields[leaf]; !ok && len(fields) < 64 {
					fields[leaf] = text.String()
				}
			}
			leaf = ""
			if depth == top {
				return name, fields, nil
			}
			depth--
		}
	}
	if top < 0 {
		return "", nil, errors.New("no answer in it")
	}
	return name, fields, nil
}

func faultFrom(fields map[string]string) *Fault {
	code, _ := strconv.Atoi(strings.TrimSpace(fields["errorCode"]))
	desc := fields["errorDescription"]
	if desc == "" {
		desc = fields["faultstring"]
	}
	return &Fault{Code: code, Description: clean(desc)}
}

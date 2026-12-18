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
	"net/url"
	"strings"
)

// errRedirect is what a redirect turns into: whitehat never follows one.
var errRedirect = errors.New("it tried to send whitehat to another address, and whitehat does not follow such redirects")

// errTooLarge is an answer longer than any router needs.
var errTooLarge = errors.New("its answer was far longer than a router's, so whitehat did not read it")

func refuseRedirect(*http.Request, []*http.Request) error { return errRedirect }

// safeClient is c with redirects refused and five seconds a request, or a
// new client like that when c is nil. The new client never goes through a
// proxy: the router is on the home network.
func safeClient(c *http.Client) *http.Client {
	if c == nil {
		return &http.Client{
			Transport: &http.Transport{
				Proxy:                  nil,
				DialContext:            (&net.Dialer{Timeout: requestTimeout}).DialContext,
				DisableKeepAlives:      true,
				ResponseHeaderTimeout:  requestTimeout,
				MaxResponseHeaderBytes: 16 << 10,
			},
			CheckRedirect: refuseRedirect,
			Timeout:       requestTimeout,
		}
	}
	safe := *c
	safe.CheckRedirect = refuseRedirect
	if safe.Timeout <= 0 || safe.Timeout > requestTimeout {
		safe.Timeout = requestTimeout
	}
	return &safe
}

// fetch sends req and reads at most limit bytes of the answer.
func fetch(ctx context.Context, client *http.Client, req *http.Request, limit int64) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	host := req.URL.Host
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, errRedirect):
			return 0, nil, fmt.Errorf("the device at %s: %w", host, errRedirect)
		case errors.As(err, &ne) && ne.Timeout():
			return 0, nil, fmt.Errorf("the device at %s did not answer within %s", host, requestTimeout)
		}
		return 0, nil, fmt.Errorf("could not reach the device at %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return 0, nil, fmt.Errorf("the device at %s: %w", host, errTooLarge)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, fmt.Errorf("could not read the answer from the device at %s: %w", host, err)
	}
	if int64(len(body)) > limit {
		return 0, nil, fmt.Errorf("the device at %s: %w", host, errTooLarge)
	}
	return resp.StatusCode, body, nil
}

// describe reads the description at loc and finds the service that lists
// forwards.
func describe(ctx context.Context, client *http.Client, loc *url.URL, loopback bool) (*Router, error) {
	req, err := http.NewRequest(http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, err
	}
	status, body, err := fetch(ctx, client, req, maxDescription)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the device at %s answered HTTP %d instead of its description", loc.Host, status)
	}
	r, err := parseDescription(loc, body, loopback)
	if err != nil {
		return nil, err
	}
	r.client = client
	return r, nil
}

type description struct {
	URLBase string `xml:"URLBase"`
	Device  device `xml:"device"`
}

type device struct {
	DeviceType   string    `xml:"deviceType"`
	FriendlyName string    `xml:"friendlyName"`
	ModelName    string    `xml:"modelName"`
	Services     []service `xml:"serviceList>service"`
	Devices      []device  `xml:"deviceList>device"`
}

type service struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

// maxDepth is how deep devices are looked for. A router nests three deep.
const maxDepth = 8

// parseDescription reads a router's description, read from loc, and returns
// the router with its best connection service.
func parseDescription(loc *url.URL, data []byte, loopback bool) (*Router, error) {
	var d description
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = charsetReader
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("the description at %s could not be read: %v", loc.Host, err)
	}
	best, found := bestService(&d.Device, 0)
	if found < 0 {
		return nil, fmt.Errorf("the device at %s does not offer a list of forwards, so it is not a router with UPnP", loc.Host)
	}

	base := loc
	if b := strings.TrimSpace(d.URLBase); b != "" {
		u, err := url.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("the description at %s gives a base address whitehat cannot read", loc.Host)
		}
		base = loc.ResolveReference(u)
	}
	ref, err := url.Parse(strings.TrimSpace(best.ControlURL))
	if err != nil {
		return nil, fmt.Errorf("the description at %s gives a control address whitehat cannot read", loc.Host)
	}
	control := base.ResolveReference(ref)
	_, home, err := homeURL(loc.String(), loopback)
	if err != nil {
		return nil, err
	}
	ctl, at, err := homeURL(control.String(), loopback)
	if err != nil {
		return nil, fmt.Errorf("the router's control address: %w", err)
	}
	if at != home {
		return nil, fmt.Errorf("the router at %s gives its control address on %s, another device or port, so whitehat does not use it", home, at)
	}

	name := clean(d.Device.FriendlyName)
	if name == "" {
		name = clean(d.Device.ModelName)
	}
	return &Router{
		Location:    loc.String(),
		ControlURL:  ctl.String(),
		ServiceType: serviceTypes[found],
		Name:        name,
		loopback:    loopback,
	}, nil
}

// bestService walks dev and the devices inside it and returns the most
// preferred connection service with its rank, or a rank of -1 when there is
// none. Of two equal ones, the first in the description wins.
func bestService(dev *device, depth int) (service, int) {
	best, found := service{}, -1
	for _, s := range dev.Services {
		rank := serviceRank(strings.TrimSpace(s.ServiceType))
		if rank >= 0 && (found < 0 || rank < found) && strings.TrimSpace(s.ControlURL) != "" {
			best, found = s, rank
		}
	}
	if depth >= maxDepth {
		return best, found
	}
	for i := range dev.Devices {
		if s, rank := bestService(&dev.Devices[i], depth+1); rank >= 0 && (found < 0 || rank < found) {
			best, found = s, rank
		}
	}
	return best, found
}

// charsetReader lets the decoder read the few encodings routers use besides
// UTF-8.
func charsetReader(label string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return in, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "windows-1252", "cp1252":
		// The input is already limited in size by fetch.
		raw, err := io.ReadAll(in)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return strings.NewReader(b.String()), nil
	}
	return nil, fmt.Errorf("it is written in %q, which whitehat does not read", clean(label))
}

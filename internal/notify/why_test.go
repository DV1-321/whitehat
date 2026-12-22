package notify

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
)

// Every failure used to read "did not answer within 10s", whatever went
// wrong. The words now say what kind it was, and still never the address,
// which holds the private topic.
func TestWhyAMessageFailed(t *testing.T) {
	const secret = "https://ntfy.example/wh-topic-nobody-may-read"
	wrap := func(err error) error { return &url.Error{Op: "Post", URL: secret, Err: err} }
	for _, c := range []struct {
		err  error
		want string
	}{
		{wrap(&net.DNSError{Err: "no such host", Name: "ntfy.example", IsNotFound: true}), "name could not be found"},
		{wrap(x509.UnknownAuthorityError{}), "certificate could not be checked"},
		{wrap(x509.HostnameError{Certificate: &x509.Certificate{}, Host: "ntfy.example"}), "certificate could not be checked"},
		{wrap(context.DeadlineExceeded), "did not answer within"},
		{wrap(context.Canceled), "stopped before"},
		{wrap(fmt.Errorf("something else about %s", secret)), "could not be reached"},
	} {
		got := unreached(c.err).Error()
		if !strings.Contains(got, c.want) {
			t.Errorf("%v: %q, want it to say %q", c.err, got, c.want)
		}
		if strings.Contains(got, "wh-topic") || strings.Contains(got, "ntfy.example") {
			t.Errorf("the address is repeated: %q", got)
		}
	}
	for status, want := range map[int]string{401: "sign-in", 403: "sign-in", 404: "nothing is at that address", 429: "too many messages", 503: "trouble of its own", 302: "another address", 418: "status 418"} {
		if got := refusedBy(status).Error(); !strings.Contains(got, want) || !strings.Contains(got, fmt.Sprint(status)) {
			t.Errorf("status %d: %q, want it to say %q", status, got, want)
		}
	}
}

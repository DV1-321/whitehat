package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// unreached says in words why a message did not get to its server. The
// transport's own error can quote the address, and the address can hold a
// private topic, so nothing of it is repeated: only what kind of failure it
// was, which is what tells the owner what to do.
func unreached(err error) error {
	var (
		dns      *net.DNSError
		netErr   net.Error
		host     x509.HostnameError
		unknown  x509.UnknownAuthorityError
		invalid  x509.CertificateInvalidError
		verify   *tls.CertificateVerificationError
		recorded tls.RecordHeaderError
	)
	switch {
	case errors.As(err, &dns):
		return errors.New("the server's name could not be found. Check that this computer is on the internet, and how the server's address is spelled")
	case errors.As(err, &host), errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &verify):
		return errors.New("the server's certificate could not be checked, so nothing was sent to it. Check the server's address, and this computer's date and time")
	case errors.As(err, &recorded):
		return errors.New("the server does not speak https at that address, so nothing was sent to it")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Errorf("the address did not answer within %s", timeout)
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("the server refused the connection: nothing answers at that address and port")
	case errors.Is(err, context.Canceled):
		return errors.New("the message was stopped before it was sent")
	}
	return errors.New("the address could not be reached")
}

// refusedBy says what a server's answer other than "done" means.
func refusedBy(status int) error {
	what := ""
	switch {
	case status == 401 || status == 403:
		what = ": the server wants a sign-in for this topic, which whitehat does not have"
	case status == 404:
		what = ": nothing is at that address on the server"
	case status == 413:
		what = ": the server finds the message too long"
	case status == 429:
		what = ": the server has had too many messages from here for now; it takes them again later"
	case status >= 500:
		what = ": the server has trouble of its own; try again later"
	case status >= 300 && status < 400:
		what = ": the server sends on to another address, and whitehat goes only to the one you gave"
	}
	return fmt.Errorf("the address answered with status %d%s", status, what)
}

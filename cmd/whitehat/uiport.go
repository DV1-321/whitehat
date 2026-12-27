package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"whitehat/internal/safefile"
)

// portFile keeps, in the environment folder, the port the page last listened
// on. A browser keeps a saved passphrase for one address, port included: a
// page on a new port each start would look to it like another site, and the
// passphrase it saved would not be offered.
const portFile = "ui-port"

// listenSteady listens on the given port, or, with none given, on the port
// the page used last time, and on any free port when that one is taken. The
// port it got is remembered for the next start. left is the port of last time
// when the page had to leave it, or 0: whoever holds it now, which can be
// another account of this computer, answers at the page's old address, and
// the person is told so (ui.Server.Left).
func listenSteady(env string, port int) (ln, ln6 net.Listener, left int, err error) {
	if port != 0 {
		ln, ln6, err = listenLocal(port)
		return ln, ln6, 0, err
	}
	if b, err := os.ReadFile(filepath.Join(env, portFile)); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p >= 1024 && p <= 65535 {
			if ln, ln6, err := listenLocal(p); err == nil {
				return ln, ln6, 0, nil
			}
			left = p
		}
	}
	ln, ln6, err = listenLocal(0)
	if err != nil {
		return nil, nil, 0, err
	}
	got := ln.Addr().(*net.TCPAddr).Port
	// Not being able to remember it costs only the browser's saved passphrase.
	_ = safefile.Write(filepath.Join(env, portFile), []byte(strconv.Itoa(got)+"\n"), 0o640)
	return ln, ln6, left, nil
}

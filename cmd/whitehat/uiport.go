package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// portFile keeps, in the environment folder, the port the page last listened
// on. A browser keeps a saved passphrase for one address, port included: a
// page on a new port each start would look to it like another site, and the
// passphrase it saved would not be offered.
const portFile = "ui-port"

// listenSteady listens on the given port, or, with none given, on the port
// the page used last time, and on any free port when that one is taken. The
// port it got is remembered for the next start.
func listenSteady(env string, port int) (net.Listener, net.Listener, error) {
	if port != 0 {
		return listenLocal(port)
	}
	if b, err := os.ReadFile(filepath.Join(env, portFile)); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p >= 1024 && p <= 65535 {
			if ln, ln6, err := listenLocal(p); err == nil {
				return ln, ln6, nil
			}
		}
	}
	ln, ln6, err := listenLocal(0)
	if err != nil {
		return nil, nil, err
	}
	got := ln.Addr().(*net.TCPAddr).Port
	// Not being able to remember it costs only the browser's saved passphrase.
	_ = os.WriteFile(filepath.Join(env, portFile), []byte(strconv.Itoa(got)+"\n"), 0o640)
	return ln, ln6, nil
}

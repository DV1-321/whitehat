//go:build linux

package contain

import (
	"context"
	"net"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestRealPorts closes a port at this computer's real firewall, the way
// ClosePort does it, and opens it again. Only when asked to, as root (see
// realTrial). The port is one the kernel hands out for the trial, so no
// service of this computer is touched:
//
//	sudo WHITEHAT_CONTAIN_REAL=1 go test -run TestRealPorts -v ./internal/contain/
func TestRealPorts(t *testing.T) {
	realTrial(t)
	if bin, err := firstBinary(nftPaths); err != nil || bin == "" {
		t.Skipf("no nft here that whitehat would run: %v", err)
	}
	portsTrial(t, ClosePort, OpenPort, ClosedPorts)
}

// TestNetnsPorts runs the same nft commands in a throwaway network
// namespace, which has a firewall of its own that ends with it. Nothing
// else is touched, and no root is needed outside it:
//
//	go test -c -o contain.test ./internal/contain/
//	unshare -rn sh -c 'ip link set lo up; WHITEHAT_PORTS_NETNS=1 ./contain.test -test.run TestNetnsPorts -test.v'
//
// It refuses to run where any interface other than lo is present, which is
// never so in a real computer's own namespace. Inside a user namespace
// nft's file belongs to nobody, so the trusted-binary check of ClosePort is
// left out here: TestRealPorts is the one that goes through it.
func TestNetnsPorts(t *testing.T) {
	if os.Getenv("WHITEHAT_PORTS_NETNS") != "1" {
		t.Skip("runs only in a throwaway network namespace; see the comment")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root inside the namespace: start it with unshare -rn")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Name != "lo" {
		t.Skipf("this is not a fresh network namespace (interfaces %v, %v); the trial would change a real firewall", ifs, err)
	}
	bin := ""
	for _, p := range nftPaths {
		if _, err := os.Stat(p); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		t.Skip("no nft here")
	}
	n := nftPorts{bin: bin, run: execRun}
	portsTrial(t, n.close, n.open, n.list)
	if there, err := n.present(ctx); err != nil || there {
		t.Fatalf("whitehat's ports table is still there after the last port was opened: %v %v", there, err)
	}
}

// portsTrial closes a port that a listener of the trial holds on loopback,
// checks the firewall says so and that loopback still reaches it, and opens
// it again.
func portsTrial(t *testing.T, closeP func(context.Context, int) (bool, error), openP func(context.Context, int) error, list func(context.Context) ([]int, error)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback to listen on (in a new namespace: ip link set lo up): %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	before, err := list(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if slices.Contains(before, port) {
		t.Skipf("port %d is closed already; this trial does not touch a rule it did not make", port)
	}
	t.Cleanup(func() {
		if now, err := list(ctx); err == nil && slices.Contains(now, port) {
			t.Errorf("the trial left port %d closed; opening it", port)
			openP(ctx, port)
		}
	})

	if already, err := closeP(ctx, port); err != nil || already {
		t.Fatalf("close %d: %v %v", port, already, err)
	}
	if now, err := list(ctx); err != nil || !slices.Contains(now, port) {
		t.Fatalf("after close: %v %v", now, err)
	}
	if already, err := closeP(ctx, port); err != nil || !already {
		t.Fatalf("close again: %v %v", already, err)
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 3*time.Second)
	if err != nil {
		t.Fatalf("loopback no longer reaches the closed port: %v", err)
	}
	c.Close()

	if err := openP(ctx, port); err != nil {
		t.Fatalf("open: %v", err)
	}
	if now, err := list(ctx); err != nil || slices.Contains(now, port) || len(now) != len(before) {
		t.Fatalf("after open: %v %v (before %v)", now, err, before)
	}
	if err := openP(ctx, port); err != nil {
		t.Fatalf("open again: %v", err)
	}
}

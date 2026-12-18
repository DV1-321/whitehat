//go:build darwin

package contain

// macOS blocks with pf, in the anchor com.apple/000.whitehat-contain: see
// unix_pf.go. IPv4 only, as on Windows.
//
// Untried on a real Mac: tested only against recorded output of pfctl and
// netstat. To try it on one, as root, on a documentation address:
//
//	sudo WHITEHAT_CONTAIN_REAL=1 go test -run TestRealFirewall -v ./internal/contain/

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
)

type local struct{}

const (
	needAdmin = "Changing the firewall needs root: run whitehat with sudo."
	manual    = "To do it by hand, as root: \"pfctl -a " + pfAnchor + " -t " + pfTable + " -T show\" lists the blocked addresses, and \"pfctl -a " + pfAnchor + " -t " + pfTable + " -T delete <address>\" takes one off."
)

const netstatPath = "/usr/sbin/netstat"

// pfTokenName is the file, in whitehat's machine-wide folder, that holds the
// token of whitehat's reference to pf (see tokenStore in unix_pf.go).
const pfTokenName = "contain-pf-token"

// fileTokens keeps the token in a file that only root can change.
type fileTokens struct{ path string }

func (t fileTokens) load() (string, bool) {
	// Not believed unless root alone could have written it, in a folder
	// only root can change.
	if admindir.Problem(t.path) != "" {
		return "", false
	}
	b, err := safefile.Read(t.path, 64)
	if err != nil {
		return "", false
	}
	token := strings.TrimSpace(string(b))
	return token, validToken(token)
}

func (t fileTokens) save(token string) error {
	if !validToken(token) {
		return errors.New("refused: not a pf token")
	}
	if err := admindir.Ensure(filepath.Dir(t.path)); err != nil {
		return err
	}
	return safefile.Write(t.path, []byte(token+"\n"), 0o600)
}

func (t fileTokens) drop() { os.Remove(t.path) }

// netstatGateways reads the default gateways from "netstat -rn -f inet".
func netstatGateways(ctx context.Context) ([]netip.Addr, error) {
	if err := trustedBinary(netstatPath); err != nil {
		return nil, err
	}
	out, _, err := execRun(ctx, "", netstatPath, "-rn", "-f", "inet")
	if err != nil {
		return nil, err
	}
	return parseNetstatGateways(out)
}

func (local) system() (unixSystem, error) {
	if !isRoot() {
		return unixSystem{}, errNotRoot
	}
	if err := trustedBinary(pfctlPath); err != nil {
		return unixSystem{}, err
	}
	dir := admindir.Dir()
	fw := pfFirewall{run: execRun, tokens: fileTokens{path: filepath.Join(dir, pfTokenName)}}
	return unixSystem{fw: fw, root: isRoot, own: ownPrefixes, gateways: netstatGateways}, nil
}

func (l local) Look(ctx context.Context) (Facts, error) {
	s, err := l.system()
	if err != nil {
		return Facts{}, err
	}
	return s.Look(ctx)
}

func (l local) Add(ctx context.Context, addr netip.Addr, in, out string) error {
	if err := checkAdd(addr, in, out); err != nil {
		return err
	}
	s, err := l.system()
	if err != nil {
		return err
	}
	return s.Add(ctx, addr, in, out)
}

func (l local) Remove(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	if err := checkNames(names); err != nil {
		return err
	}
	s, err := l.system()
	if err != nil {
		return err
	}
	return s.Remove(ctx, names)
}

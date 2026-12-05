// Package scan gives the agent an outside view of the hosts in the charter:
// which TCP ports actually answer from the machine the agent runs on. It runs
// nmap, and it is built so that it cannot be turned into anything else:
//
//   - The nmap arguments are compiled in (Args). There is no way to pass
//     others: no scripts, no version probes, no UDP, no OS detection.
//   - Targets are worked out, never typed in on the command line. An address
//     is scanned only if a host in the charter reported it as its own in its
//     newest snapshot, or, for a host with no collector (a phone), the owner
//     wrote it in the charter. Either way it must be a private or tailnet
//     IPv4 address on a network this machine sits on. Public addresses are
//     never scanned.
//   - A person starts it (whitehat scan). Nothing schedules it.
//
// With -ssh, the scan also asks each SSH server it found which sign-in
// methods it offers, under the same rules (sshprobe.go).
//
// A TCP connect scan opens a connection to each port and closes it again. It
// sends no data to the service and changes nothing on the target.
package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/snapshot"
)

// Schema identifies the scan file format.
const Schema = "whitehat.scan/v1"

// Args are the only arguments nmap is ever run with; the target address is
// added at the end. -sT with --unprivileged is a plain TCP connect scan, which
// needs no administrator rights and no packet-capture driver. -Pn skips the
// ping (Windows firewalls drop it), -n skips DNS lookups, so nothing about the
// hosts is sent to a name server.
func Args() []string {
	return []string{"-sT", "--unprivileged", "-Pn", "-n", "--top-ports", "1000", "-T3",
		"--max-retries", "2", "--host-timeout", "5m", "-oX", "-"}
}

// Coverage says, for the report, what a scan does and does not look at.
const Coverage = "nmap's 1000 most common TCP ports, by TCP connect; no UDP, no other ports, no service or version detection"

// Scan is the result of one run.
type Scan struct {
	Schema     string    `json:"schema"`
	Scanner    string    `json:"scanner"` // the machine the scan was run from
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Nmap       Tool      `json:"nmap"`
	Targets    []Target  `json:"targets"`
	Skipped    []string  `json:"skipped,omitempty"` // addresses and hosts left out, with the reason
	// SSHProbe is set when the scan also asked the SSH servers which sign-in
	// methods they offer (whitehat scan -ssh; sshprobe.go).
	SSHProbe *SSHProbe `json:"ssh_probe,omitempty"`

	File   string `json:"-"`
	SHA256 string `json:"-"`
}

// Tool describes the nmap binary that ran.
type Tool struct {
	Path    string   `json:"path"`
	Version string   `json:"version"`
	SHA256  string   `json:"sha256"`
	Args    []string `json:"args"`
}

// Target is one address of one charter host.
type Target struct {
	Host     string `json:"host"`
	Address  string `json:"address"`
	Scope    string `json:"scope"` // lan or tailnet
	Open     []int  `json:"open"`  // open TCP ports
	Closed   int    `json:"closed"`
	Filtered int    `json:"filtered"`
	Error    string `json:"error,omitempty"`
	Millis   int64  `json:"millis"`
	// SSH is what the SSH server at this address answered when asked which
	// sign-in methods it offers; nil when it was not asked.
	SSH *SSHAnswer `json:"ssh,omitempty"`
}

var tailnet4 = mustCIDR("100.64.0.0/10")
var linkLocal4 = mustCIDR("169.254.0.0/16")

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// Plan works out what may be scanned. local is the list of networks this
// machine is attached to (net.InterfaceAddrs). onlyHost, when not empty,
// limits the plan to one charter host.
func Plan(c *charter.Charter, snaps map[string]*snapshot.Snapshot, local []*net.IPNet, onlyHost string) (targets []Target, skipped []string) {
	onTailnet := false
	for _, n := range local {
		if ip := n.IP.To4(); ip != nil && tailnet4.Contains(ip) {
			onTailnet = true
		}
	}
	isLocal := func(ip net.IP) bool {
		for _, n := range local {
			if n.IP.Equal(ip) {
				return true
			}
		}
		return false
	}
	attached := func(ip net.IP) bool {
		for _, n := range local {
			if l := n.IP.To4(); l == nil || l.IsLoopback() || tailnet4.Contains(l) || linkLocal4.Contains(l) {
				continue
			}
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, h := range c.Hosts {
		if onlyHost != "" && !strings.EqualFold(onlyHost, h.Name) {
			continue
		}
		if h.Collector == "k8s" {
			continue // a cluster has no address of its own; the computer it runs on is a host
		}
		s := snaps[h.Name]
		// A host without a collector cannot report its addresses; the owner
		// may have written one in the charter. It passes the same checks.
		var reported []string
		switch {
		case h.Collector == "adb" && h.Address == "":
			skipped = append(skipped, h.Name+": a phone does not report its address and the charter gives none for it (add an address column to the Hosts table)")
			continue
		case h.Collector == "adb":
			reported = []string{h.Address}
		case s != nil:
			for _, row := range s.Rows("interface_addresses") {
				reported = append(reported, row["address"])
			}
		case h.Collector == "none" && h.Address != "":
			reported = []string{h.Address}
		case h.Collector == "none":
			skipped = append(skipped, h.Name+": it has no collector and the charter gives no address for it (add an address column to the Hosts table)")
			continue
		default:
			skipped = append(skipped, h.Name+": no snapshot, so its addresses are not known")
			continue
		}
		seen := map[string]bool{}
		n := 0
		var own []string
		for _, addr := range reported {
			ip := net.ParseIP(strings.TrimSpace(addr))
			if ip == nil || ip.To4() == nil {
				continue // IPv6 is not scanned in this version
			}
			ip = ip.To4()
			a := ip.String()
			if seen[a] || ip.IsLoopback() || linkLocal4.Contains(ip) {
				continue
			}
			seen[a] = true
			switch {
			case isLocal(ip):
				own = append(own, a)
			case tailnet4.Contains(ip):
				if !onTailnet {
					skipped = append(skipped, h.Name+" "+a+": this machine is not on the tailnet")
					continue
				}
				targets = append(targets, Target{Host: h.Name, Address: a, Scope: "tailnet"})
				n++
			case !ip.IsPrivate():
				skipped = append(skipped, h.Name+" "+a+": a public address; never scanned")
			case !attached(ip):
				skipped = append(skipped, h.Name+" "+a+": not on a network this machine is attached to (an internal or virtual network of that host)")
			default:
				targets = append(targets, Target{Host: h.Name, Address: a, Scope: "lan"})
				n++
			}
		}
		if n == 0 && len(own) > 0 {
			skipped = append(skipped, h.Name+": its addresses ("+strings.Join(own, ", ")+") are this machine's own, and a machine cannot give an outside view of itself")
		} else if n == 0 && s != nil && !s.Has("interface_addresses") {
			skipped = append(skipped, h.Name+": its snapshot has no interface addresses")
		}
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Host != targets[j].Host {
			return targets[i].Host < targets[j].Host
		}
		return targets[i].Address < targets[j].Address
	})
	return targets, skipped
}

// LocalNets lists the networks this machine is attached to.
func LocalNets() []*net.IPNet {
	addrs, _ := net.InterfaceAddrs()
	var out []*net.IPNet
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n)
		}
	}
	return out
}

// Options control one run.
type Options struct {
	NmapPath    string
	AllowUnsafe bool // run even if a non-administrator could replace the nmap binary (testing only)
	Stderr      io.Writer
}

var versionRe = regexp.MustCompile(`Nmap version (\d+(?:\.\d+)+)`)

// Run scans the planned targets one at a time.
func Run(ctx context.Context, targets []Target, skipped []string, opt Options) (*Scan, error) {
	if opt.Stderr == nil {
		opt.Stderr = io.Discard
	}
	bin, err := resolveNmap(opt.NmapPath)
	if err != nil {
		return nil, err
	}
	if problem := collect.BinaryProblem(bin); problem != "" && !opt.AllowUnsafe {
		return nil, fmt.Errorf("refusing to run %s: %s (install nmap where only administrators can write, or pass -allow-unsafe-nmap for testing)", bin, problem)
	}
	sum, err := collect.FileSHA256(bin)
	if err != nil {
		return nil, err
	}
	env := minimalEnv()
	vctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	vcmd := exec.CommandContext(vctx, bin, "--version")
	vcmd.Env = env
	out, err := vcmd.CombinedOutput()
	cancel()
	if err != nil {
		return nil, fmt.Errorf("%s --version failed: %v", bin, err)
	}
	m := versionRe.FindSubmatch(out)
	if m == nil {
		return nil, fmt.Errorf("%s does not look like nmap", bin)
	}
	host, _ := os.Hostname()
	sc := &Scan{Schema: Schema, Scanner: strings.ToLower(host), StartedAt: time.Now().UTC().Truncate(time.Second),
		Nmap: Tool{Path: bin, Version: string(m[1]), SHA256: sum, Args: Args()}, Skipped: skipped}
	for _, t := range targets {
		ip := net.ParseIP(t.Address)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("target %q is not an IPv4 address", t.Address) // cannot happen with Plan; never pass anything else to nmap
		}
		t.Address = ip.To4().String()
		fmt.Fprintf(opt.Stderr, "  %-10s %-16s ", t.Host, t.Address)
		runOne(ctx, bin, env, &t)
		if t.Error != "" {
			fmt.Fprintf(opt.Stderr, "error: %s\n", t.Error)
		} else {
			fmt.Fprintf(opt.Stderr, "%d open, %d closed, %d no answer\n", len(t.Open), t.Closed, t.Filtered)
		}
		sc.Targets = append(sc.Targets, t)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	sc.FinishedAt = time.Now().UTC().Truncate(time.Second)
	return sc, nil
}

func runOne(ctx context.Context, bin string, env []string, t *Target) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append(Args(), t.Address)...)
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	start := time.Now()
	err := cmd.Run()
	t.Millis = time.Since(start).Milliseconds()
	if err != nil {
		t.Error = firstLine(errb.String())
		if t.Error == "" {
			t.Error = err.Error()
		}
		return
	}
	if err := ParseXML(out.Bytes(), t); err != nil {
		t.Error = err.Error()
	}
}

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
		} `xml:"address"`
		Ports struct {
			Extra []struct {
				State string `xml:"state,attr"`
				Count int    `xml:"count,attr"`
			} `xml:"extraports"`
			Ports []struct {
				Proto string `xml:"protocol,attr"`
				ID    int    `xml:"portid,attr"`
				State struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

// ParseXML reads nmap's XML output for one target into t. nmap's output is
// treated as untrusted: only port numbers and the three fixed states are kept,
// and only from the host entry for the address that was asked for.
func ParseXML(b []byte, t *Target) error {
	var r nmapRun
	if err := xml.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("nmap output is not XML: %w", err)
	}
	t.Open, t.Closed, t.Filtered = []int{}, 0, 0
	found := false
	for _, h := range r.Hosts {
		match := false
		for _, a := range h.Addresses {
			match = match || a.Addr == t.Address
		}
		if !match {
			continue
		}
		found = true
		count := func(state string, n int) {
			switch {
			case n <= 0 || n > 65535:
			case state == "closed":
				t.Closed += n
			case strings.Contains(state, "filtered"):
				t.Filtered += n
			}
		}
		for _, e := range h.Ports.Extra {
			count(e.State, e.Count)
		}
		for _, p := range h.Ports.Ports {
			if p.Proto != "tcp" || p.ID < 1 || p.ID > 65535 {
				continue
			}
			if p.State.State == "open" {
				t.Open = append(t.Open, p.ID)
			} else {
				count(p.State.State, 1)
			}
		}
	}
	if !found {
		return fmt.Errorf("nmap reported nothing for %s", t.Address)
	}
	sort.Ints(t.Open)
	return nil
}

// Probe says where the nmap that "whitehat scan" would use is installed. It
// does not run it.
func Probe() (string, error) { return resolveNmap("") }

func resolveNmap(path string) (string, error) {
	var candidates []string
	if path != "" {
		candidates = []string{path}
	} else if runtime.GOOS == "windows" {
		for _, e := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"} {
			if d := os.Getenv(e); d != "" {
				candidates = append(candidates, filepath.Join(d, "Nmap", "nmap.exe"))
			}
		}
	} else {
		candidates = []string{"/usr/bin/nmap", "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap"}
	}
	if p := firstProgram(candidates); p != "" {
		return p, nil
	}
	if path != "" {
		return "", fmt.Errorf("nmap not found at %s", path)
	}
	return "", fmt.Errorf("nmap not found in its standard install folder; install it (https://nmap.org/download) or pass -nmap <path>")
}

// minimalEnv keeps variables from the calling shell away from nmap.
func minimalEnv() []string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return []string{"SystemRoot=" + root, "windir=" + root, "PATH=" + root + `\System32;` + root}
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// Save writes the scan next to the other scans of an environment.
func (s *Scan) Save(path string) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".whitehat-scan-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Load reads one scan file.
func Load(path string) (*Scan, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Scan
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: not a whitehat scan: %w", path, err)
	}
	if s.Schema != Schema || s.StartedAt.IsZero() {
		return nil, fmt.Errorf("%s: not a whitehat scan (schema %q)", path, s.Schema)
	}
	sum := sha256.Sum256(raw)
	s.File, s.SHA256 = path, hex.EncodeToString(sum[:])
	s.cleanSSH()
	return &s, nil
}

// LoadLatest returns the newest scan in dir that is not dated in the future,
// or nil when there is none.
func LoadLatest(dir string, now time.Time) (*Scan, []string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var latest *Scan
	var problems []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		s, err := Load(filepath.Join(dir, e.Name()))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if s.StartedAt.After(now.Add(snapshot.FutureTolerance)) {
			problems = append(problems, s.File+": dated in the future; ignored")
			continue
		}
		if latest == nil || s.StartedAt.After(latest.StartedAt) {
			latest = s
		}
	}
	return latest, problems
}

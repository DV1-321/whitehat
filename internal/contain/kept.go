package contain

// Putting whitehat's firewall changes back after a restart.
//
// Windows keeps its firewall rules across a restart. Linux (nftables,
// iptables) and macOS (pf) keep theirs in memory only: after a restart the
// rules are gone, while the record in the environment folder still says
// "blocked", and a closed port is open again.
//
// So on those systems every block and every closed port whitehat made is also
// noted in a list of its own, in whitehat's machine-wide folder, which only
// root can change (internal/admindir). Restore, which the hourly task runs
// (three minutes after a start, then every hour), makes again what the list
// names and the firewall no longer has.
//
// The list, not the record in the environment folder, is what Restore goes
// by: the environment folder is the person's, and a program running as them
// must not be able to have root block an address by writing a file. Each
// address goes through the same refusals as a new block.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
)

// KeptName is the list, in whitehat's machine-wide folder.
const KeptName = "firewall-kept.json"

type keptBlock struct {
	Address string     `json:"address"`
	Until   *time.Time `json:"until,omitempty"`
}

type keptList struct {
	Blocks []keptBlock `json:"blocks"`
	Ports  []int       `json:"ports"`
}

// What the list needs from the system; tests put their own here.
var (
	// forgets: this system's firewall loses its rules at a restart.
	forgets     = runtime.GOOS != "windows"
	keptDir     = admindir.Dir
	keptEnsure  = admindir.Ensure
	keptTrusted = admindir.Trusted
	portsNow    = closedPorts
	portShut    = closePort
)

func keptPath() string { return filepath.Join(keptDir(), KeptName) }

// loadKept reads the list. A missing one is empty. One that others than root
// could have written, or that is not exactly what this package writes, is an
// error, and nothing is made from it.
func loadKept() (keptList, error) {
	var k keptList
	p := keptPath()
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxRecord {
		return k, fmt.Errorf("%s is not a list of whitehat's", p)
	}
	if err := keptTrusted(p); err != nil {
		return k, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return k, err
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return keptList{}, fmt.Errorf("%s could not be read: %w", p, err)
	}
	if len(k.Blocks) > maxEntries || len(k.Ports) > maxEntries {
		return keptList{}, fmt.Errorf("%s lists more than whitehat ever makes", p)
	}
	for _, b := range k.Blocks {
		if a, err := netip.ParseAddr(b.Address); err != nil || !a.Is4() || a.String() != b.Address {
			return keptList{}, fmt.Errorf("%s: %q is not a plain IPv4 address", p, b.Address)
		}
	}
	for _, port := range k.Ports {
		if checkPort(port) != nil {
			return keptList{}, fmt.Errorf("%s: %d is not a port", p, port)
		}
	}
	return k, nil
}

// keep changes the list. On a system whose firewall forgets nothing it does
// nothing. A list that cannot be trusted is started again from what is being
// noted now.
func keep(change func(*keptList)) error {
	if !forgets || keptDir() == "" {
		return nil
	}
	if err := keptEnsure(keptDir()); err != nil {
		return err
	}
	k, _ := loadKept()
	change(&k)
	sort.Slice(k.Blocks, func(i, j int) bool { return k.Blocks[i].Address < k.Blocks[j].Address })
	sort.Ints(k.Ports)
	if k.Blocks == nil {
		k.Blocks = []keptBlock{}
	}
	if k.Ports == nil {
		k.Ports = []int{}
	}
	b, _ := json.MarshalIndent(k, "", " ")
	return safefile.Write(keptPath(), append(b, '\n'), 0o644)
}

func (k *keptList) dropBlock(a netip.Addr) {
	k.Blocks = slices.DeleteFunc(k.Blocks, func(b keptBlock) bool { return b.Address == a.String() })
}

func keepBlock(a netip.Addr, until *time.Time) error {
	return keep(func(k *keptList) {
		k.dropBlock(a)
		k.Blocks = append(k.Blocks, keptBlock{Address: a.String(), Until: until})
	})
}

func forgetBlocks(gone []netip.Addr) error {
	if len(gone) == 0 {
		return nil
	}
	return keep(func(k *keptList) {
		for _, a := range gone {
			k.dropBlock(a)
		}
	})
}

func keepPort(port int) error {
	return keep(func(k *keptList) {
		if !slices.Contains(k.Ports, port) {
			k.Ports = append(k.Ports, port)
		}
	})
}

func forgetPort(port int) error {
	return keep(func(k *keptList) {
		k.Ports = slices.DeleteFunc(k.Ports, func(p int) bool { return p == port })
	})
}

// keptNote is said with a block or a closed port that works now but could not
// be noted for after a restart.
func keptNote(err error) string {
	return fmt.Sprintf("it could not be noted for after a restart (%v): this computer's firewall forgets its rules when it restarts, so whitehat would not put this one back", err)
}

// Restored is what Restore made again.
type Restored struct {
	Blocks []netip.Addr
	Ports  []int
}

// Restore makes again the blocks and the closed ports that whitehat made on
// this computer and its firewall lost at a restart. On Windows, whose
// firewall keeps its rules, it does nothing. It needs administrator rights;
// the hourly task has them. A block whose time is up is not made again and
// leaves the list. never is the charter's hosts, as for Block.
func Restore(ctx context.Context, env string, opt Options, now time.Time) (Restored, error) {
	var done Restored
	if !forgets || keptDir() == "" {
		return done, nil
	}
	k, err := loadKept()
	if err != nil || len(k.Blocks)+len(k.Ports) == 0 {
		return done, err
	}
	if opt.Sys == nil {
		opt.Sys = local{}
	}
	var errs []error
	if len(k.Blocks) > 0 {
		blocks, err := restoreBlocks(ctx, env, k.Blocks, opt, now)
		done.Blocks = blocks
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(k.Ports) > 0 {
		ports, err := restorePorts(ctx, k.Ports)
		done.Ports = ports
		if err != nil {
			errs = append(errs, err)
		}
	}
	return done, errors.Join(errs...)
}

func restoreBlocks(ctx context.Context, env string, kept []keptBlock, opt Options, now time.Time) ([]netip.Addr, error) {
	facts, err := opt.Sys.Look(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read the firewall, so no block was put back: %w", err)
	}
	l := index(facts)
	var back, due []netip.Addr
	var errs []error
	for _, b := range kept {
		a, _ := netip.ParseAddr(b.Address)
		if b.Until != nil && !now.Before(*b.Until) {
			due = append(due, a)
			continue
		}
		if l.both(a) {
			continue
		}
		// What was right to block once may not be now: this computer may have
		// taken the address, or the charter may name it.
		if err := check(a, opt.Never); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := checkLocal(a, facts); err != nil {
			errs = append(errs, err)
			continue
		}
		in, out := "", ""
		var stale []string
		for _, d := range []struct {
			dir  string
			name *string
		}{{"in", &in}, {"out", &out}} {
			if l.good(d.dir, a) {
				continue
			}
			if *d.name = ruleName(d.dir, a); l.has(d.dir, a) {
				stale = append(stale, *d.name)
			}
		}
		if len(stale) > 0 {
			if err := opt.Sys.Remove(ctx, stale); err != nil {
				errs = append(errs, fmt.Errorf("the block on %s could not be put back: %w", a, err))
				continue
			}
		}
		if err := opt.Sys.Add(ctx, a, in, out); err != nil {
			errs = append(errs, fmt.Errorf("the block on %s could not be put back: %w", a, err))
			continue
		}
		back = append(back, a)
	}
	if len(due) > 0 {
		if err := forgetBlocks(due); err != nil {
			errs = append(errs, err)
		}
	}
	if len(back) == 0 {
		return nil, errors.Join(errs...)
	}
	// Believe the firewall, and have the record in the environment folder say
	// what it says.
	after, err := opt.Sys.Look(ctx)
	if err != nil {
		return nil, errors.Join(append(errs, fmt.Errorf("blocks were put back but the firewall could not be read back: %w", err))...)
	}
	l = index(after)
	rec, lerr := load(env)
	var made []netip.Addr
	for _, a := range back {
		if !l.both(a) {
			errs = append(errs, fmt.Errorf("the block on %s was put back, but the firewall does not show it", a))
			continue
		}
		made = append(made, a)
		if lerr != nil {
			continue
		}
		i := rec.find(a)
		if i < 0 {
			rec.Blocks = append(rec.Blocks, entry(a, now, 0, ""))
			i = len(rec.Blocks) - 1
			for _, b := range kept {
				if b.Address == a.String() {
					rec.Blocks[i].Until = b.Until
				}
			}
		}
		rec.Blocks[i].Confirmed, rec.Blocks[i].Note = true, "put back after a restart of this computer"
	}
	if lerr == nil && len(made) > 0 && env != "" {
		if err := save(env, rec, now); err != nil {
			errs = append(errs, err)
		}
	}
	return made, errors.Join(errs...)
}

func restorePorts(ctx context.Context, kept []int) ([]int, error) {
	closed, err := portsNow(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read the firewall, so no port was closed again: %w", err)
	}
	var back []int
	var errs []error
	for _, port := range kept {
		if slices.Contains(closed, port) {
			continue
		}
		if _, err := portShut(ctx, port); err != nil {
			errs = append(errs, fmt.Errorf("port %d could not be closed again: %w", port, err))
			continue
		}
		back = append(back, port)
	}
	return back, errors.Join(errs...)
}

// Package badaddr says whether an address this computer talks to is on a
// public list of known attacker addresses: abuse.ch's Feodo Tracker (botnet
// command servers, one address each) and Spamhaus's DROP lists (ranges taken
// over by criminals, IPv4 and IPv6).
//
// The lists are downloaded whole by internal/feeds and matched here, on this
// computer; nothing about the computer or what it talks to is sent anywhere.
// Private, local, shared, multicast and documentation addresses never match:
// an entry that names or touches them is left out when the lists are read.
package badaddr

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"whitehat/internal/feeds"
)

// Hit says that an address is on a list.
type Hit struct {
	Address netip.Addr // the address asked about; IPv4 written in IPv6 is given as IPv4
	Source  string     // "feodo" or "drop"
	Detail  string     // the malware family for Feodo Tracker (may be ""), the SBL id for DROP
	// Range is what the list names: a /32 or /128 for one address, or the
	// narrowest listed range that holds the address.
	Range netip.Prefix
}

// Source says what was read from one list.
type Source struct {
	Key     string // "feodo", "drop" or "drop6"
	Loaded  bool   // the file was there and could be read
	Entries int    // addresses or ranges kept
	Unread  int    // entries that could not be read
	// LeftOut counts the entries left out on purpose: they name or touch
	// private, local, shared, multicast or documentation addresses, are a
	// range too wide to be a real listing, repeat an entry already kept, or
	// come after the cap on all lists together.
	LeftOut int
	// CheckedAt is when whitehat last had the publisher's current copy, from
	// the record kept beside the file; zero when there is no record.
	CheckedAt time.Time
	// Published is the time stamp the DROP list carries; zero for Feodo
	// Tracker, which carries none.
	Published time.Time
	Problem   string // why a file that is there could not be read, or what was cut
}

// MaxEntries caps the entries kept from all lists together. Feodo Tracker
// holds a few hundred at most and DROP a few thousand; the cap keeps a
// broken or hostile file from filling memory.
const MaxEntries = 200000

// maxEntries is MaxEntries, lowered by tests.
var maxEntries = MaxEntries

// Too wide to be a listing: no list of attackers names more than a /8 of
// IPv4 or a /16 of IPv6 in one entry, so such an entry is a mistake.
const (
	widest4 = 8
	widest6 = 16
)

// special are the ranges that never match: an address in them is not on the
// internet, or not one whose owner a public list can know.
var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",       // "this network", and the unspecified address
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // shared address space (carrier-grade NAT)
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation (TEST-NET-1)
		"192.168.0.0/16",  // private
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation (TEST-NET-2)
		"203.0.113.0/24",  // documentation (TEST-NET-3)
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, and the broadcast address
		"::/127",          // unspecified and loopback
		"::ffff:0:0/96",   // IPv4 written in IPv6; such entries are read as IPv4 first
		"64:ff9b:1::/48",  // local IPv4/IPv6 translation
		"100::/64",        // discard-only
		"2001:db8::/32",   // documentation
		"3fff::/20",       // documentation
		"fc00::/7",        // unique local (private)
		"fe80::/10",       // link-local
		"fec0::/10",       // site-local, deprecated
		"ff00::/8",        // multicast
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// touchesSpecial says whether a range overlaps any of the special ranges,
// even in part.
func touchesSpecial(p netip.Prefix) bool {
	for _, s := range special {
		if s.Overlaps(p) {
			return true
		}
	}
	return false
}

// isSpecial says whether an address is in one of the special ranges.
func isSpecial(a netip.Addr) bool {
	for _, s := range special {
		if s.Contains(a) {
			return true
		}
	}
	return false
}

// entry is one kept listing.
type entry struct {
	source string // "feodo" or "drop"
	detail string
	rng    netip.Prefix
}

// span is a run of addresses whose narrowest listed range is ranges[e]. The
// spans of one family are sorted and do not overlap, so one binary search
// finds the narrowest range that holds an address.
type span struct {
	lo, hi netip.Addr
	e      int
}

// List is the lists, read and ready to match. The zero List matches nothing.
// A List is not changed once made, so many goroutines may match at once.
type List struct {
	exact   map[netip.Addr]entry // Feodo Tracker's addresses
	ranges  []entry              // DROP's ranges
	v4, v6  []span
	sources []Source
}

// Load reads the lists from the threat data folder, whichever of them are
// there. A list that is not downloaded is not an error: its Source says it
// was not loaded. A file that is there and cannot be read is: the error says
// which, and the List still holds the others.
func Load(dataDir string) (*List, error) {
	st := feeds.NewStore(dataDir)
	b := newBuilder()
	var errs []error
	for _, src := range []feeds.Source{feeds.FeodoSource(), feeds.DROPSource(), feeds.DROP6Source()} {
		info := Source{Key: src.Key}
		if m, ok := st.ReadMeta(src.File); ok {
			info.CheckedAt = m.FetchedAt
			if m.CheckedAt.After(info.CheckedAt) {
				info.CheckedAt = m.CheckedAt
			}
		}
		f, err := os.Open(filepath.Join(dataDir, filepath.FromSlash(src.File)))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			info.Problem = err.Error()
		default:
			err = b.read(src.Key, f, &info)
			f.Close()
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("%s: %w", src.Key, err))
		}
		b.l.sources = append(b.l.sources, info)
	}
	return b.done(), errors.Join(errs...)
}

// Parse reads the lists from readers; a nil reader is a list that is not
// there. It is Load without the folder, for tests and for lists held in
// memory. The sources are named "feodo", "drop" and "drop6" in that order.
func Parse(feodo, drop, drop6 io.Reader) (*List, error) {
	b := newBuilder()
	var errs []error
	for _, in := range []struct {
		key string
		r   io.Reader
	}{{"feodo", feodo}, {"drop", drop}, {"drop6", drop6}} {
		info := Source{Key: in.key}
		if in.r != nil {
			if err := b.read(in.key, in.r, &info); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", in.key, err))
			}
		}
		b.l.sources = append(b.l.sources, info)
	}
	return b.done(), errors.Join(errs...)
}

// builder gathers the entries of the lists and then makes the spans.
type builder struct {
	l    *List
	seen map[netip.Prefix]bool // DROP ranges already kept
	n    int                   // entries kept from all lists
	over int                   // entries of the list being read that the cap left out
}

func newBuilder() *builder {
	return &builder{l: &List{exact: map[netip.Addr]entry{}}, seen: map[netip.Prefix]bool{}}
}

// read takes one list. key says which.
func (b *builder) read(key string, r io.Reader, info *Source) error {
	b.over = 0
	defer b.capped(info)
	if key == "feodo" {
		l, err := feeds.ParseFeodo(r)
		if err != nil {
			info.Problem = err.Error()
			return err
		}
		info.Loaded, info.Unread = true, l.Bad
		for _, s := range l.Servers {
			b.addAddr(s.Addr, s.Malware, info)
		}
		return nil
	}
	l, err := feeds.ParseDROP(r)
	if err != nil {
		info.Problem = err.Error()
		return err
	}
	info.Loaded, info.Unread, info.Published = true, l.Bad, l.Published
	// A download is checked whole before it is kept (internal/feeds); a file
	// put here another way may be cut short, and is used, but not quietly.
	switch {
	case l.Records < 0:
		info.Problem = "the file has no closing line; it may be cut short"
	case l.Records < len(l.Ranges) || l.Records > len(l.Ranges)+l.Bad:
		info.Problem = fmt.Sprintf("the closing line says %d ranges, %d were read", l.Records, len(l.Ranges))
	}
	for _, d := range l.Ranges {
		b.addRange(d.Prefix, d.SBL, info)
	}
	return nil
}

// capped notes in info that the cap cut the list just read.
func (b *builder) capped(info *Source) {
	if b.over == 0 {
		return
	}
	if info.Problem != "" {
		info.Problem += "; "
	}
	info.Problem += fmt.Sprintf("the lists together hold more than %d entries; %d of this one were left out", maxEntries, b.over)
}

// full says whether the cap is reached, and counts one more entry left out
// for it.
func (b *builder) full() bool {
	if b.n < maxEntries {
		return false
	}
	b.over++
	return true
}

// addAddr keeps one address of Feodo Tracker's.
func (b *builder) addAddr(a netip.Addr, malware string, info *Source) {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || isSpecial(a) {
		info.LeftOut++
		return
	}
	if _, dup := b.l.exact[a]; dup || b.full() {
		info.LeftOut++
		return
	}
	b.l.exact[a] = entry{source: "feodo", detail: malware, rng: netip.PrefixFrom(a, a.BitLen())}
	b.n++
	info.Entries++
}

// addRange keeps one range of DROP's.
func (b *builder) addRange(p netip.Prefix, sbl string, info *Source) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		info.LeftOut++
		return
	}
	// IPv4 written in IPv6 is read as IPv4, as addresses are.
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	widest := widest6
	if p.Addr().Is4() {
		widest = widest4
	}
	if p.Bits() < widest || touchesSpecial(p) || b.seen[p] || b.full() {
		info.LeftOut++
		return
	}
	b.seen[p] = true
	b.l.ranges = append(b.l.ranges, entry{source: "drop", detail: sbl, rng: p})
	b.n++
	info.Entries++
}

// done makes the spans of both families.
func (b *builder) done() *List {
	l := b.l
	var four, six []int
	for i, e := range l.ranges {
		if e.rng.Addr().Is4() {
			four = append(four, i)
		} else {
			six = append(six, i)
		}
	}
	l.v4, l.v6 = l.spans(four), l.spans(six)
	return l
}

// spans flattens the ranges named by idx, all of one family, into sorted
// runs that do not overlap, each with its narrowest range. Two ranges written
// as prefixes either do not overlap or one holds the other, so a walk in order
// of start, wider first, with a stack of the ranges still open, is enough.
func (l *List) spans(idx []int) []span {
	sort.Slice(idx, func(i, j int) bool {
		a, b := l.ranges[idx[i]].rng, l.ranges[idx[j]].rng
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	var out []span
	type open struct {
		hi netip.Addr
		e  int
	}
	var stack []open
	var cur netip.Addr // the first address of the stack's top not yet in a span
	// closeBefore closes the open ranges that end before lo; all of them
	// when lo is not valid.
	closeBefore := func(lo netip.Addr) {
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			if lo.IsValid() && !top.hi.Less(lo) {
				return
			}
			if cur.Compare(top.hi) <= 0 {
				out = append(out, span{cur, top.hi, top.e})
			}
			stack = stack[:len(stack)-1]
			if cur = top.hi.Next(); !cur.IsValid() {
				// The range ended at the last address of all; every range
				// still open ends there too and has no addresses left.
				stack = stack[:0]
				return
			}
		}
	}
	for _, i := range idx {
		lo := l.ranges[i].rng.Addr()
		closeBefore(lo)
		if len(stack) > 0 && cur.Less(lo) {
			out = append(out, span{cur, lo.Prev(), stack[len(stack)-1].e})
		}
		stack = append(stack, open{lastAddr(l.ranges[i].rng), i})
		cur = lo
	}
	closeBefore(netip.Addr{})
	return out
}

// lastAddr is the last address of a range.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(b)
}

// Match says whether an address is on a list. IPv4 written in IPv6 is read
// as IPv4 first. An address on Feodo Tracker's list is named by that entry
// even when a DROP range holds it too, since it says which malware uses it.
// Private, local, shared, multicast and documentation addresses never match.
func (l *List) Match(a netip.Addr) (Hit, bool) {
	if l == nil || !a.IsValid() {
		return Hit{}, false
	}
	a = a.Unmap().WithZone("")
	if isSpecial(a) {
		return Hit{}, false
	}
	if e, ok := l.exact[a]; ok {
		return Hit{Address: a, Source: e.source, Detail: e.detail, Range: e.rng}, true
	}
	spans := l.v6
	if a.Is4() {
		spans = l.v4
	}
	// The first span that starts after a; the one before it may hold a.
	i := sort.Search(len(spans), func(i int) bool { return a.Less(spans[i].lo) })
	if i == 0 || spans[i-1].hi.Less(a) {
		return Hit{}, false
	}
	e := l.ranges[spans[i-1].e]
	return Hit{Address: a, Source: e.source, Detail: e.detail, Range: e.rng}, true
}

// Len is the number of addresses and ranges kept from all lists.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.exact) + len(l.ranges)
}

// Sources says what was read from each list, in the order feodo, drop,
// drop6.
func (l *List) Sources() []Source {
	if l == nil {
		return nil
	}
	return append([]Source(nil), l.sources...)
}

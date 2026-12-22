package llm

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"regexp"
	"sort"
	"strings"

	"whitehat/internal/hostname"
)

// Private are names a service on the internet should not see, by kind. The
// caller fills them from what it knows (the charter's computers, accounts
// and owner, the names the inventories report); this computer's own name
// and account are added here.
type Private struct {
	Hosts  []string // computers
	Users  []string // accounts
	Others []string // anything else: the owner, the environment, serial numbers
}

// Before anything goes to a service on the internet, the names and addresses
// that point at the person's computers are swapped for stand-ins such as
// host-1, user-1 or lan-address-1, and the stand-ins in the reply are
// swapped back. The model still sees which things are the same and what kind
// of thing each is (a computer, an account, an address on the home network,
// on the tailnet or on the internet), but not what they are called or where.
//
// Hidden: the names in Private, this computer's name and account, the
// account in a user folder (C:\Users\name, /home/name), the account in
// user@host, addresses (IPv4, IPv6, MAC), Windows account IDs (SIDs) and
// names under private domains (.local, .lan, .home.arpa, .internal,
// .localdomain, .ts.net). Kept: loopback, "any" and multicast addresses and
// built-in accounts such as root or Administrator, which point at no one.
// A four-part version number written after a word such as "version" or
// "installed" is kept; one that is not may be taken for an address and
// hidden, which costs the model a version and nothing more. The same number
// is hidden after such a word too once it stands anywhere without one: what
// is an address in one place is not sent as a version in another.
type hider struct {
	addrs map[string]bool   // IPv4-shaped text that stands somewhere as an address
	words []hidden          // names to hide, longest first
	stand map[string]string // real text, lower case -> stand-in
	back  map[string]string // stand-in -> real text
	n     map[string]int    // kind -> stand-ins made so far
	sent  string            // everything to be sent, lower case
}

type hidden struct{ text, kind string }

// builtIn are account names that point at no one.
var builtIn = map[string]bool{
	"public": true, "default": true, "default user": true, "all users": true, "defaultuser0": true,
	"administrator": true, "admin": true, "guest": true, "root": true, "system": true, "nobody": true,
	"daemon": true, "git": true, "localservice": true, "networkservice": true, "wdagutilityaccount": true,
	"defaultaccount": true, "www-data": true, "shared": true,
}

var (
	sidRe     = regexp.MustCompile(`S-1-5-21(?:-\d+){3,4}`)
	atRe      = regexp.MustCompile(`([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	folderRe  = regexp.MustCompile(`(?i)(?:^|[\s"'=(]|[a-z]:\\?)[\\/](?:users|home)[\\/]+([^\\/"'\s:*?<>|,;]+)`)
	macRe     = regexp.MustCompile(`(?i)[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}`)
	ip4Re     = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	ip6Re     = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}`)
	privDomRe = regexp.MustCompile(`(?i)(?:[a-z0-9-]+\.)+(?:ts\.net|home\.arpa|localdomain|local|lan|internal)\b`)
	standRe   = regexp.MustCompile(`(?i)\b(?:host|user|name|lan-address|tailnet-address|internet-address|mac-address|sid)-\d+\b`)
	// shownRe is a stand-in wherever it stands: hide also puts one beside an
	// underscore, where \b sees no edge.
	shownRe   = regexp.MustCompile(`(?i)(?:host|user|name|lan-address|tailnet-address|internet-address|mac-address|sid)-\d+`)
	versionRe = regexp.MustCompile(`(?i)(version|ver|installed|fixed|release|build|update|upgrade|latest|patch)\W{0,4}$`)
)

// newHider prepares the stand-ins for one conversation. Names are gathered
// from every message first, so a name seen in a later message is hidden in
// the earlier ones too.
func newHider(p Private, msgs []message) *hider {
	h := &hider{stand: map[string]string{}, back: map[string]string{}, n: map[string]int{}}
	var all strings.Builder
	for _, m := range msgs {
		all.WriteString(m.Content)
		all.WriteByte('\n')
	}
	text := all.String()
	h.sent = strings.ToLower(text)
	seen := map[string]bool{}
	add := func(s, kind string) {
		s = strings.TrimSpace(s)
		if i := strings.LastIndexAny(s, `\/`); kind == "user" && i >= 0 {
			s = s[i+1:]
		}
		if kind == "host" && net.ParseIP(s) == nil {
			s = strings.SplitN(s, ".", 2)[0]
		}
		k := strings.ToLower(s)
		if len(s) < 2 || len(s) == 2 && shortWord[k] || seen[k] || builtIn[k] || net.ParseIP(s) != nil {
			return
		}
		seen[k] = true
		h.words = append(h.words, hidden{s, kind})
	}
	if name, err := os.Hostname(); err == nil {
		add(strings.SplitN(name, ".", 2)[0], "host")
	}
	for _, name := range hostname.Names() { // a Mac has one more
		add(strings.SplitN(name, ".", 2)[0], "host")
	}
	if u, err := user.Current(); err == nil {
		if dom, acct, ok := strings.Cut(u.Username, `\`); ok {
			add(dom, "host")
			add(acct, "user")
		} else {
			add(u.Username, "user")
		}
		add(u.Name, "name")
	}
	for _, s := range p.Hosts {
		add(s, "host")
	}
	for _, s := range p.Users {
		add(s, "user")
	}
	for _, s := range p.Others {
		add(s, "name")
	}
	for _, m := range folderRe.FindAllStringSubmatch(text, -1) {
		add(m[1], "user")
	}
	for _, m := range atRe.FindAllStringSubmatch(text, -1) {
		add(m[1], "user")
	}
	sort.SliceStable(h.words, func(i, j int) bool { return len(h.words[i].text) > len(h.words[j].text) })
	// Which numbers stand as addresses, anywhere in what is sent.
	h.addrs = map[string]bool{}
	replaceBounded(text, ip4Re, `0-9A-Za-z.`, nil, func(m string) (string, bool) {
		if ip := net.ParseIP(m); ip != nil && addressKind(ip) != "" {
			h.addrs[m] = true
		}
		return m, false
	})
	return h
}

// shortWord are words of two letters that a name of two letters is not
// hidden as: an account called "me" or a computer called "pc" names no one,
// and hiding every such word would leave the model a text it cannot read.
// Any other name of two letters ("al", "jo") is hidden.
var shortWord = map[string]bool{
	"am": true, "an": true, "as": true, "at": true, "be": true, "by": true, "do": true, "go": true, "he": true,
	"id": true, "if": true, "in": true, "ip": true, "is": true, "it": true, "me": true, "my": true, "no": true,
	"of": true, "ok": true, "on": true, "or": true, "os": true, "pc": true, "so": true, "to": true, "up": true,
	"us": true, "we": true,
}

// standIn returns the stand-in for orig, making one of the given kind the
// first time. A stand-in that already occurs in what is sent is skipped, so
// that swapping back can never touch text that was there before.
func (h *hider) standIn(orig, kind string) string {
	k := strings.ToLower(orig)
	if s, ok := h.stand[k]; ok {
		return s
	}
	var s string
	for {
		h.n[kind]++
		s = fmt.Sprintf("%s-%d", kind, h.n[kind])
		if !strings.Contains(h.sent, s) {
			break
		}
	}
	h.stand[k], h.back[s] = s, orig
	return s
}

// hide returns s with every private name and address replaced.
func (h *hider) hide(s string) string {
	s = sidRe.ReplaceAllStringFunc(s, func(m string) string { return h.standIn(m, "sid") })
	s = replaceBounded(s, macRe, `0-9A-Za-z:-`, nil, func(m string) (string, bool) { return h.standIn(m, "mac-address"), true })
	s = replaceBounded(s, ip6Re, `0-9A-Za-z:.`, nil, func(m string) (string, bool) {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() != nil || hexDigits(m) < 3 {
			return m, false
		}
		kind := addressKind(ip)
		if kind == "" {
			return m, false
		}
		return h.standIn(m, kind), true
	})
	s = replaceIPv4(s, h)
	for _, w := range h.words {
		s = replaceWord(s, w.text, func() string { return h.standIn(w.text, w.kind) })
	}
	return replaceBounded(s, privDomRe, `0-9A-Za-z.-`, nil, func(m string) (string, bool) {
		low := strings.ToLower(m)
		if strings.HasSuffix(low, ".docker.internal") {
			return m, false
		}
		labels := strings.Split(m, ".")
		suffix := 1
		if strings.HasSuffix(low, ".ts.net") || strings.HasSuffix(low, ".home.arpa") {
			suffix = 2
		}
		for i := 0; i < len(labels)-suffix; i++ {
			if l := strings.ToLower(labels[i]); !standRe.MatchString(labels[i]) && !commonLabel[l] {
				labels[i] = h.standIn(labels[i], "name")
			}
		}
		return strings.Join(labels, "."), true
	})
}

// commonLabel are parts of private names that point at no one, such as the
// svc and cluster of Kubernetes service names.
var commonLabel = map[string]bool{"svc": true, "cluster": true, "pod": true, "default": true, "kube-system": true}

// show swaps the stand-ins in a reply back for what they stand for. A
// stand-in the model made up is left as it is.
func (h *hider) show(s string) string {
	var b strings.Builder
	last := 0
	for _, loc := range shownRe.FindAllStringIndex(s, -1) {
		i, j := loc[0], loc[1]
		if i > 0 && s[i-1] < 0x80 && s[i-1] != '_' && wordByte(s[i-1]) && s[i-1] != '-' {
			continue // the end of a longer word ("localhost-1")
		}
		if orig, ok := h.back[strings.ToLower(s[i:j])]; ok {
			b.WriteString(s[last:i])
			b.WriteString(orig)
			last = j
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// used reports whether anything was hidden.
func (h *hider) used() bool { return len(h.back) > 0 }

const hiddenNote = `Names and addresses in this conversation were replaced with stand-ins: host-1 is a computer, user-1 an account, name-1 another name, lan-address-1 an address on the home network, tailnet-address-1 one on the owner's private tailnet, internet-address-1 one on the internet, mac-address-1 a network card and sid-1 a Windows account ID. The same stand-in always means the same thing. Write stand-ins exactly as they appear; they are swapped back after you answer. Do not guess what they stand for.`

// hideAll returns the conversation as it may be sent, with a note to the
// model when anything was hidden.
func (h *hider) hideAll(msgs []message) []message {
	out := make([]message, 0, len(msgs)+1)
	for _, m := range msgs {
		out = append(out, message{m.Role, h.hide(m.Content)})
	}
	if h.used() {
		out = append([]message{{"system", hiddenNote}}, out...)
	}
	return out
}

func addressKind(ip net.IP) string {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return ""
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return "tailnet-address"
	}
	if _, tail6, _ := net.ParseCIDR("fd7a:115c:a1e0::/48"); tail6.Contains(ip) {
		return "tailnet-address"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "lan-address"
	}
	return "internet-address"
}

// replaceIPv4 hides IPv4 addresses, leaving version numbers that follow a
// word such as "version" and anything that is part of a longer dotted run.
func replaceIPv4(s string, h *hider) string {
	return replaceBounded(s, ip4Re, `0-9A-Za-z.`, h.addrs, func(m string) (string, bool) {
		ip := net.ParseIP(m)
		if ip == nil {
			return m, false
		}
		kind := addressKind(ip)
		if kind == "" {
			return m, false
		}
		return h.standIn(m, kind), true
	})
}

// replaceBounded replaces the matches of re that stand on their own: the
// byte before and the byte after are not in the class edge (a regexp
// character class body). A dot after the match counts only when more of the
// same run follows it, so an address that ends a sentence is still found.
// An IPv4-shaped match after a word such as "version" is a version and kept,
// unless it is in addrs: there it stands somewhere else as an address.
func replaceBounded(s string, re *regexp.Regexp, edge string, addrs map[string]bool, f func(string) (string, bool)) string {
	edgeRe := regexp.MustCompile(`[` + edge + `]`)
	in := func(k int) bool { return k >= 0 && k < len(s) && edgeRe.MatchString(s[k:k+1]) }
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringIndex(s, -1) {
		i, j := loc[0], loc[1]
		if i == j || in(i-1) {
			continue
		}
		if in(j) && !(s[j] == '.' && !in(j+1)) {
			continue
		}
		if re == ip4Re && versionRe.MatchString(s[max(0, i-24):i]) && !inside(s[i:j]) && !addrs[s[i:j]] {
			continue
		}
		rep, ok := f(s[i:j])
		if !ok {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString(rep)
		last = j
	}
	b.WriteString(s[last:])
	return b.String()
}

// replaceWord replaces word wherever it stands as a whole word, in any case.
// Letters, digits, '_' and '-' join a word; a dot does not, so the name in
// pc1.local is found.
func replaceWord(s, word string, stand func() string) string {
	n := len(word)
	var b strings.Builder
	last := 0
	for i := 0; i+n <= len(s); i++ {
		if !strings.EqualFold(s[i:i+n], word) || i > 0 && wordByte(s[i-1]) || i+n < len(s) && wordByte(s[i+n]) {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString(stand())
		last = i + n
		i += n - 1
	}
	b.WriteString(s[last:])
	return b.String()
}

func wordByte(c byte) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func hexDigits(s string) int {
	n := 0
	for _, c := range strings.ToLower(s) {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			n++
		}
	}
	return n
}

// inside reports an address in a range that home networks and tailnets use
// and version numbers do not. Such a number is an address whatever word
// stands before it ("update 192.168.1.20"), and is never passed on as if it
// were a version. 10.x.y.z is left out: programs do have such versions.
func inside(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	for _, p := range []string{"192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16", "100.64.0.0/10"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return true
		}
	}
	return false
}

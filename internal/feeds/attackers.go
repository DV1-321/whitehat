package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Two public lists of known attacker addresses. Each is downloaded whole,
// once a day with the rest of the threat data: the request is a plain GET of
// the list, so nothing about this computer beyond whitehat's version in the
// User-Agent, and none of the addresses it talks to, is ever sent out. The
// addresses this computer talks to are compared with the lists on this
// computer (internal/badaddr).
//
//   - abuse.ch Feodo Tracker: the addresses of botnet command servers
//     (Emotet, QakBot, Dridex and the like), each one address.
//   - Spamhaus DROP ("Don't Route Or Peer"): ranges of addresses taken over
//     by criminals or used for nothing but attacks, for IPv4 and IPv6.

const (
	feodoURL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
	dropURL  = "https://www.spamhaus.org/drop/drop_v4.json"
	drop6URL = "https://www.spamhaus.org/drop/drop_v6.json"

	dropLicense    = "Spamhaus DROP terms: free of charge"
	dropLicenseURL = "https://www.spamhaus.org/drop/terms/"
	dropTerms      = "Free of charge under Spamhaus's DROP terms. Spamhaus asks that the lists be fetched automatically no more often than once an hour; whitehat fetches them once a day. The terms forbid using the Spamhaus name in marketing. Used locally; this project does not redistribute the lists."

	// maxListEntries caps one list. Feodo Tracker holds a few hundred
	// addresses at most and DROP a few thousand ranges; a file with far more
	// is broken or hostile, not a list.
	maxListEntries = 200000
	// maxListLine caps one line of the DROP list. Its lines are under 100
	// characters and the closing line about 200.
	maxListLine = 4096
	// maxFeodoBytes caps the Feodo Tracker file as it is read.
	maxFeodoBytes = 16 << 20
)

// FeodoSource is abuse.ch's Feodo Tracker list of botnet command servers.
// The list may be empty: that says no server is known right now.
func FeodoSource() Source {
	return Source{
		Key:        "feodo",
		URLs:       []string{feodoURL},
		File:       "abusech/feodo-ipblocklist.json",
		License:    "CC0 1.0 (public domain dedication)",
		LicenseURL: "https://feodotracker.abuse.ch/blocklist/",
		Terms:      "Published by abuse.ch under CC0; free to use. Used locally; this project does not redistribute it.",
		MaxBytes:   4 << 20,
		Accept:     "application/json",
		Validate: func(p string) error {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			l, err := ParseFeodo(f)
			if err != nil {
				return err
			}
			// The list is made by a program: an entry that cannot be read
			// means the file is not what whitehat expects, and the copy it
			// has stays in use.
			if l.Bad > 0 {
				return fmt.Errorf("Feodo Tracker: %d of %d entries could not be read", l.Bad, l.Bad+len(l.Servers))
			}
			return nil
		},
	}
}

// DROPSource is Spamhaus's DROP list of IPv4 ranges.
func DROPSource() Source {
	return dropSource("drop", dropURL, "spamhaus/drop_v4.json", 100)
}

// DROP6Source is Spamhaus's DROP list of IPv6 ranges.
func DROP6Source() Source {
	return dropSource("drop6", drop6URL, "spamhaus/drop_v6.json", 1)
}

// dropSource is one of the two DROP files. least is the fewest ranges a
// whole file can hold: the IPv4 list has held well over a thousand for years.
func dropSource(key, url, file string, least int) Source {
	return Source{
		Key:        key,
		URLs:       []string{url},
		File:       file,
		License:    dropLicense,
		LicenseURL: dropLicenseURL,
		Terms:      dropTerms,
		MaxBytes:   4 << 20,
		Validate: func(p string) error {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			l, err := ParseDROP(f)
			if err != nil {
				return err
			}
			return l.check(least)
		},
	}
}

// FeodoServer is one botnet command server on the Feodo Tracker list.
type FeodoServer struct {
	Addr       netip.Addr // IPv4 written in IPv6 is read as IPv4
	Port       int        // 0 when the list gives none
	Online     bool       // "online" when the list was made; servers stay listed a while after they go quiet
	Malware    string     // the malware family, as abuse.ch names it
	FirstSeen  string
	LastOnline string
}

// FeodoList is what ParseFeodo read.
type FeodoList struct {
	Servers []FeodoServer
	Bad     int // entries left out because they could not be read
}

// ParseFeodo reads the Feodo Tracker list: a JSON array of objects. An entry
// whose address cannot be read is left out and counted; a file that is not
// an array is an error. An empty array is a list with no servers.
func ParseFeodo(r io.Reader) (*FeodoList, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxFeodoBytes+1))
	if err != nil {
		return nil, fmt.Errorf("Feodo Tracker: %w", err)
	}
	if len(b) > maxFeodoBytes {
		return nil, fmt.Errorf("Feodo Tracker: larger than %d MB; refused", maxFeodoBytes>>20)
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '[' {
		return nil, errors.New("Feodo Tracker: not a JSON array")
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("Feodo Tracker: %w", err)
	}
	if len(raw) > maxListEntries {
		return nil, fmt.Errorf("Feodo Tracker: more than %d entries; refused", maxListEntries)
	}
	l := &FeodoList{}
	for _, e := range raw {
		var o map[string]json.RawMessage
		if json.Unmarshal(e, &o) != nil || o == nil {
			l.Bad++
			continue
		}
		a, ok := parseAddr(jsonString(o["ip_address"]))
		if !ok {
			l.Bad++
			continue
		}
		l.Servers = append(l.Servers, FeodoServer{
			Addr:       a,
			Port:       jsonPort(o["port"]),
			Online:     strings.EqualFold(jsonString(o["status"]), "online"),
			Malware:    clip(Clean(jsonString(o["malware"])), 64),
			FirstSeen:  clip(Clean(jsonString(o["first_seen"])), 32),
			LastOnline: clip(Clean(jsonString(o["last_online"])), 32),
		})
	}
	return l, nil
}

// DROPRange is one range on a DROP list.
type DROPRange struct {
	Prefix netip.Prefix // masked: host bits written in the list are cleared
	SBL    string       // Spamhaus's id of the listing, such as "SBL123456"
}

// DROPList is what ParseDROP read.
type DROPList struct {
	Ranges []DROPRange
	// Records is how many ranges the closing line says the file holds, or
	// -1 when there is no closing line: a file cut short has none.
	Records   int
	Published time.Time // the closing line's time stamp; zero without one
	Bad       int       // lines left out because they could not be read
}

// ParseDROP reads a DROP list: one JSON object a line, each a range, then a
// closing line of "type":"metadata" that says how many ranges there are. A
// line that cannot be read, or is longer than any line of the list, is left
// out and counted; lines of another type are passed over.
func ParseDROP(r io.Reader) (*DROPList, error) {
	l := &DROPList{Records: -1}
	br := bufio.NewReaderSize(r, maxListLine)
	lines := 0
	for {
		line, long, err := readLine(br)
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("DROP: %w", err)
		}
		if long {
			l.Bad++
		} else if t := bytes.TrimSpace(line); len(t) > 0 {
			if lines++; lines > maxListEntries+1 {
				return nil, fmt.Errorf("DROP: more than %d lines; refused", maxListEntries)
			}
			l.read(t)
		}
		if err == io.EOF {
			return l, nil
		}
	}
}

// read takes one line of a DROP list.
func (l *DROPList) read(line []byte) {
	var o map[string]json.RawMessage
	if json.Unmarshal(line, &o) != nil || o == nil {
		l.Bad++
		return
	}
	if typ := jsonString(o["type"]); typ != "" {
		if typ == "metadata" {
			l.Records = -1
			if n, ok := jsonNumber(o["records"]); ok && n <= maxListEntries {
				l.Records = int(n)
			}
			if ts, ok := jsonNumber(o["timestamp"]); ok && ts > 0 && ts < 1<<40 {
				l.Published = time.Unix(ts, 0).UTC()
			}
		}
		return
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(jsonString(o["cidr"])))
	if err != nil || p.Addr().Zone() != "" {
		l.Bad++
		return
	}
	l.Ranges = append(l.Ranges, DROPRange{Prefix: p.Masked(), SBL: clip(Clean(jsonString(o["sblid"])), 32)})
}

// check says whether a parsed file is a whole DROP list: it has its closing
// line, that line's count is the number of ranges read, and every line could
// be read.
func (l *DROPList) check(least int) error {
	switch {
	case l.Records < 0:
		return errors.New("DROP: no closing line with the count of ranges; the file is cut short or is not the DROP list")
	case l.Bad > 0:
		return fmt.Errorf("DROP: %d lines could not be read", l.Bad)
	case l.Records != len(l.Ranges):
		return fmt.Errorf("DROP: the closing line says %d ranges, %d were read", l.Records, len(l.Ranges))
	case len(l.Ranges) < least:
		return fmt.Errorf("DROP: only %d ranges; expected at least %d", len(l.Ranges), least)
	}
	return nil
}

// readLine returns the next line without its end. long is true for a line
// longer than the reader's buffer, which is passed over whole.
func readLine(br *bufio.Reader) (line []byte, long bool, err error) {
	line, err = br.ReadSlice('\n')
	if err != bufio.ErrBufferFull {
		return line, false, err
	}
	for err == bufio.ErrBufferFull {
		_, err = br.ReadSlice('\n')
	}
	return nil, true, err
}

// parseAddr reads one address as a list writes it. An address with a zone
// ("fe80::1%eth0") names no host on the internet and is not taken.
func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// jsonString is a JSON string's text, or "" for anything else.
func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// jsonNumber is a whole number of at least 0, written as a number or as text.
func jsonNumber(raw json.RawMessage) (int64, bool) {
	s := strings.Trim(string(bytes.TrimSpace(raw)), `"`)
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n >= 0
}

// jsonPort is a port number, or 0 when there is none that can be read.
func jsonPort(raw json.RawMessage) int {
	n, ok := jsonNumber(raw)
	if !ok || n > 65535 {
		return 0
	}
	return int(n)
}

// clip cuts s to at most n bytes, not in the middle of a letter.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

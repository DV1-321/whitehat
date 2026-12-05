package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/decoy"
	"whitehat/internal/snapshot"
)

// Decoy reads and decoy sign-ins are the one place where the collector takes
// whole Security events from osquery instead of counts. Two things keep that
// narrow.
//
// The SQL is fixed. It cannot name the decoys of this computer, which are in
// a file, so it asks for the events that mention any of the compiled-in decoy
// file names or account names (decoy.FileNames, decoy.AccountNames), newest
// first, at most DecoyEventLimit of them.
//
// The answer is then cut down here, before anything is written: an event is
// kept only when it is about a file or the account recorded in this
// computer's decoy list, and of a kept event only a short fixed list of
// fields is kept, each checked for its shape. The event text itself (the
// "data" column, which for a sign-in holds every account name and address in
// the event) is dropped and never reaches a snapshot. When no decoy of the
// kind is recorded the query is not run at all.
//
// Not confirmed on a real osquery: the fields are read from "data" as
// {"EventData":{...}}, the layout internal/assess/events.go already relies on
// for event 7045. The names inside (ObjectName, ProcessName, TargetUserName,
// IpAddress and so on) are the ones Windows documents for these events; that
// osquery passes them on under those names needs one look at a real event.

// DecoyEventLimit is the most events one decoy query returns.
const DecoyEventLimit = 200

// Names of the two cuts (Query.Post).
const (
	postDecoyReads   = "decoy-reads"
	postDecoySignIns = "decoy-signins"
)

// DecoySignInEvents are the Security events read for the decoy account:
// a sign-in (4624), a failed one (4625), a sign-in with typed credentials
// (4648), and the account being enabled (4722), given a new password (4724)
// or changed (4738).
var DecoySignInEvents = []string{"4624", "4625", "4648", "4722", "4724", "4738"}

var likeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,40}$`)

// likeAny builds "(data LIKE '%a%' OR data LIKE '%b%')" from compiled-in
// names. A name that could end the quoted text stops the program at start-up:
// the names are part of the binary, and a test checks them. ("_" matches any
// one character in LIKE, so "svc_backup" also brings "svc-backup"; the cut
// afterwards compares the whole name.)
func likeAny(names []string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		if !likeName.MatchString(n) {
			panic("collect: decoy name " + strconv.Quote(n) + " cannot be put in a query")
		}
		parts[i] = "data LIKE '%" + n + "%'"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func decoyEventSQL(ids, ms string, names []string) string {
	return "SELECT datetime, eventid, data FROM windows_eventlog WHERE channel = 'Security' AND eventid IN (" + ids + ") AND timestamp = '" + ms + "' AND " +
		likeAny(names) + " ORDER BY datetime DESC LIMIT " + strconv.Itoa(DecoyEventLimit) + ";"
}

func decoyReadsSQL(ms string) string { return decoyEventSQL("4663", ms, decoy.FileNames()) }
func decoySignInsSQL(ms string) string {
	return decoyEventSQL(strings.Join(DecoySignInEvents, ","), ms, decoy.AccountNames)
}

// decoyAsked reports whether the list records a decoy of the kind a cut is
// about.
func decoyAsked(post string, recs []decoy.Record) bool {
	if post == postDecoySignIns {
		return decoy.Account(recs) != ""
	}
	for _, r := range recs {
		if r.Kind == "" || r.Kind == decoy.KindFile {
			return true
		}
	}
	return false
}

// decoyNotAsked is the table for a decoy query that was not run because no
// decoy of its kind is recorded.
func decoyNotAsked(q Query) snapshot.Table {
	sum := sha256.Sum256([]byte(q.SQL))
	return snapshot.Table{Source: "osquery", Query: q.SQL, QuerySHA: hex.EncodeToString(sum[:]), Rows: []map[string]string{},
		Redacted: []string{"not-run:no-decoy-of-this-kind-recorded"}}
}

var (
	hexWord  = regexp.MustCompile(`^0[xX][0-9A-Fa-f]{1,16}$`)
	sidWord  = regexp.MustCompile(`^S-1-[0-9]{1,3}(?:-[0-9]{1,10}){0,14}$`)
	typeWord = regexp.MustCompile(`^[0-9]{1,2}$`)
	numWord  = regexp.MustCompile(`^(?:0[xX][0-9A-Fa-f]{1,8}|[0-9]{1,10})$`)
	timeWord = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]{8,20}(?:Z|[+-][0-9:]{5})?$`)
)

func shaped(re *regexp.Regexp, v string) string {
	if re.MatchString(v) {
		return v
	}
	return ""
}

// eventData returns the EventData fields of one event as text.
func eventData(data string) map[string]string {
	var ev struct{ EventData map[string]any }
	if json.Unmarshal([]byte(data), &ev) != nil {
		return nil
	}
	out := make(map[string]string, len(ev.EventData))
	for k, v := range ev.EventData {
		switch x := v.(type) {
		case string:
			out[k] = x
		case float64:
			out[k] = strconv.FormatFloat(x, 'f', -1, 64)
		}
	}
	return out
}

// decoyCreationSlack is how long after the decoy account was recorded its
// events are still taken for whitehat's own: creating an account logs that it
// was changed and given a password.
const decoyCreationSlack = 2 * time.Minute

// keepDecoyEvents cuts the answer of a decoy query down to the events about
// this computer's recorded decoys and to the fixed fields. It builds every
// row afresh, so nothing else of the answer can stay. When the query returned
// as many events as its limit allows, older ones may be missing; a last row
// {"marker": "limit"} says so.
func keepDecoyEvents(t snapshot.Table, post string, recs []decoy.Record) snapshot.Table {
	raw := t.Rows
	t.Rows = []map[string]string{}
	t.Redacted = append(t.Redacted, "data:"+post)
	if t.Error != "" {
		return t
	}
	files := map[string]string{} // lower-case path -> the path as recorded
	account, created := "", time.Time{}
	for _, r := range recs {
		switch r.Kind {
		case "", decoy.KindFile:
			files[strings.ToLower(r.Path)] = r.Path
		case decoy.KindAccount:
			account, created = r.Name, r.Planted
		}
	}
	signIn := map[string]bool{}
	for _, id := range DecoySignInEvents {
		signIn[id] = true
	}
	for _, row := range raw {
		ev := eventData(row["data"])
		if ev == nil {
			continue
		}
		when := shaped(timeWord, row["datetime"])
		switch post {
		case postDecoyReads:
			path, ok := files[strings.ToLower(ev["ObjectName"])]
			if !ok || row["eventid"] != "4663" {
				continue
			}
			program := noControl(ev["ProcessName"])
			if len(program) > 260 {
				program = ""
			}
			t.Rows = append(t.Rows, map[string]string{
				"datetime": when, "path": path, "program": program,
				"pid": shaped(numWord, ev["ProcessId"]), "access": shaped(hexWord, ev["AccessMask"]), "sid": shaped(sidWord, ev["SubjectUserSid"]),
			})
		case postDecoySignIns:
			if account == "" || !strings.EqualFold(ev["TargetUserName"], account) || !signIn[row["eventid"]] {
				continue
			}
			if at, err := time.Parse(time.RFC3339Nano, when); err == nil && !created.IsZero() && at.Before(created.Add(decoyCreationSlack)) {
				continue // whitehat creating the account
			}
			source := ""
			if a, err := netip.ParseAddr(strings.TrimSpace(ev["IpAddress"])); err == nil {
				source = a.Unmap().WithZone("").String()
			}
			t.Rows = append(t.Rows, map[string]string{
				"datetime": when, "eventid": row["eventid"], "account": account, "source": source,
				"logon_type": shaped(typeWord, ev["LogonType"]), "status": shaped(hexWord, ev["Status"]), "sub_status": shaped(hexWord, ev["SubStatus"]),
			})
		}
	}
	if len(raw) >= DecoyEventLimit {
		t.Rows = append(t.Rows, map[string]string{"marker": "limit", "n": fmt.Sprint(DecoyEventLimit)})
	}
	return t
}

// noControl drops control characters from a piece of host text.
func noControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s)
}

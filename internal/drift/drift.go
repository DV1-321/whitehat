// Package drift compares two snapshots of the same host and lists what
// changed between them: rows that appeared, rows that went away and rows whose
// values differ. It only reads the two snapshots; it decides nothing. The
// assessor chooses which changes deserve a finding.
package drift

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"whitehat/internal/snapshot"
)

// Change is one difference between the previous and the current snapshot.
type Change struct {
	Table   string `json:"table"`
	Kind    string `json:"kind"` // added, removed, changed
	Subject string `json:"subject"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`

	// ID names the thing itself in the stable forms of normalize.go, together
	// with what it runs or allows: the same listener, firewall rule, task or
	// startup entry has the same ID in every snapshot, and one that runs
	// another program has another. Callers that ask "was this here before?"
	// compare IDs (see IDs), never Subjects.
	ID string `json:"-"`

	// Row is the current row (the previous one for a removed row), for callers
	// that need more than the text. Was is the previous row of a changed one.
	// Rows and WasRows are every row read under the same key (several
	// programs of one name on dynamic ports are one listener).
	Row     map[string]string   `json:"-"`
	Was     map[string]string   `json:"-"`
	Rows    []map[string]string `json:"-"`
	WasRows []map[string]string `json:"-"`
}

// spec says how the rows of one table are matched between two snapshots.
type spec struct {
	key    []string // columns that identify a row; empty means the table has one row
	ignore []string // columns that change by themselves and mean nothing
	// keyFn makes the key for tables that need more than columns: the key
	// rows are matched by, the key as read, and the text shown.
	keyFn func(row map[string]string, n *norm) (key, raw, subject string)
	drop  func(row map[string]string) bool // rows left out of the comparison
	// stable gives some columns a stable form (normalize.go): rows are matched
	// and compared in that form and shown as they were read.
	stable map[string]func(n *norm, v string) string
	// id names the value columns that are part of a row's ID besides its key:
	// what the row runs or allows.
	id []string
	// rawID: the ID holds the key as read, not its stable form. A task named
	// like one of Windows' SoftLanding tasks must not count as known because
	// Windows' own were there before.
	rawID bool
	// rows: every row is its own entry, so a second row exactly like one
	// already there is an addition and not lost in the first.
	rows bool
}

// skipped tables change on every run or are judged elsewhere.
var skipped = map[string]bool{
	"uptime":       true, // always different
	"apt_pending":  true, // the pending-updates check reports this
	"apt_metadata": true, // timestamps of package lists
	// Event counts and scan records move on every run; the events check judges them.
	"events_defender":      true,
	"events_security":      true,
	"events_system":        true,
	"events_application":   true,
	"new_services":         true,
	"malwarebytes_records": true,
	"events_antivirus":     true,
	"ssh_signins":          true,
	"ssh_sources":          true,
	"reach_defender":       true,
	"reach_security":       true,
	"reach_system":         true,
	"reach_application":    true,
	// Open connections, sign-ins, profile loads and backup times move on
	// every run; the attacker-address, unused and backup checks judge them.
	"connections":          true,
	"signins":              true,
	"profile_loads":        true,
	"backup_events":        true,
	"restore_points":       true,
	"bitlocker_key_backup": true,
	"reach_bitlocker":      true,
	"file_history":         true,
	"backup_snapshots":     true,
	"time_machine":         true,
	"time_machine_disks":   true,
	// Answers to a closer look the agent asked for (collect.Looks): what was
	// running at one moment.
	"look_scripts":   true,
	"look_power":     true,
	"decoys":         true, // the decoy check judges these
	"decoy_reads":    true, // events of the last 30 days; the decoy check judges them
	"decoy_signins":  true,
	"whitehat_alone": true, // whitehat's own record; the overview shows it
	// The weekly tests' records change each week; their own checks judge them.
	"alarm_test":   true,
	"restore_test": true,
	"adb_info":     true, // the tool that read a phone, not the phone
}

var specs = map[string]spec{
	"osquery_info": {},
	// The collector writes its osquery config to a fresh temporary folder on
	// every run, so that path always differs.
	"osquery_flags":       {key: []string{"name"}, drop: func(row map[string]string) bool { return row["name"] == "config_path" }},
	"system_info":         {},
	"os_version":          {},
	"windows_build":       {key: []string{"name"}, ignore: []string{"key"}},
	"kernel_info":         {},
	"secureboot":          {},
	"interface_addresses": {key: []string{"interface", "address"}, ignore: []string{"friendly_name"}},
	"listening_ports": {keyFn: listenerKey, ignore: []string{"pid", "family", "port", "protocol", "address", "process"},
		stable: map[string]func(*norm, string) string{"process_path": (*norm).path}, id: []string{"process_path"}},
	"users":             {key: []string{"username"}},
	"admins":            {key: []string{"username", "groupname"}},
	"deb_packages":      {key: []string{"name", "arch"}, ignore: []string{"source"}},
	"rpm_packages":      {key: []string{"name", "arch"}},
	"kernel_modules":    {key: []string{"name"}, ignore: []string{"size", "used_by", "status"}},
	"sysctl":            {key: []string{"name"}},
	"services":          {keyFn: serviceKey, ignore: []string{"id", "name", "display_name", "active_state", "sub_state", "status"}},
	"key_files":         {key: []string{"path"}},
	"authorized_keys":   {key: []string{"username", "key_file", "key"}, ignore: []string{"uid"}},
	"disk_encryption":   {key: []string{"name"}},
	"docker_containers": {key: []string{"name"}, ignore: []string{"id", "status"}},
	"docker_images":     {key: []string{"id"}, ignore: []string{"created", "size_bytes"}},
	"programs":          {key: []string{"name"}, ignore: []string{"install_date", "publisher"}},
	"patches":           {key: []string{"hotfix_id"}, ignore: []string{"description", "installed_on"}},
	"kernel_guard":      {key: []string{"key", "name"}},
	"uac_settings":      {key: []string{"key", "name"}},
	"bitlocker":         {key: []string{"drive_letter"}},
	// Security Center's verdict on User Account Control depends on the session
	// that asks (see uac_settings, which holds the settings themselves).
	"security_center":   {ignore: []string{"user_account_control"}},
	"security_products": {key: []string{"type", "name"}},
	"ssh_server_files":  {key: []string{"path"}},
	"firewall_profiles": {key: []string{"key", "name"}},
	"firewall_rules": {key: []string{"name", "app_name", "protocol", "local_ports", "remote_addresses", "service_name"},
		stable: map[string]func(*norm, string) string{"name": (*norm).name, "app_name": (*norm).path},
		id:     []string{"action", "profile_domain", "profile_private", "profile_public"}, rows: true},
	"iptables":          {key: []string{"chain", "target", "protocol", "src_ip", "dst_ip", "dst_port", "iniface"}},
	"firewall_files":    {key: []string{"path"}},
	"mac_firewall":      {},
	"apps":              {key: []string{"name"}, ignore: []string{"bundle_identifier"}},
	"homebrew_packages": {key: []string{"name"}},
	"sip_config":        {key: []string{"config_flag"}},
	"startup_items":     {key: []string{"name", "source", "username"}, stable: map[string]func(*norm, string) string{"path": (*norm).path}, id: []string{"path"}},
	"launch_items":      {key: []string{"path"}, ignore: []string{"run_at_load"}, stable: map[string]func(*norm, string) string{"program": (*norm).path}, id: []string{"program"}},
	"scheduled_tasks": {key: []string{"path"}, ignore: []string{"name"}, rawID: true,
		stable: map[string]func(*norm, string) string{"path": func(_ *norm, v string) string { return taskPath(v) }, "action": (*norm).path}, id: []string{"action"}},
	"crontab": {key: []string{"path", "command"}},
	// A phone read over adb. An app's version moves with every update, which
	// is the store doing its work.
	"props":           {key: []string{"name"}},
	"settings":        {key: []string{"name"}},
	"device_state":    {key: []string{"name"}},
	"packages":        {key: []string{"name"}, ignore: []string{"version_code"}},
	"system_packages": {key: []string{"name"}, ignore: []string{"version_code"}},
	"device_admins":   {key: []string{"package", "component"}},
	"install_sources": {key: []string{"package"}},
}

// DynamicPortStart is the first port of the range operating systems hand out
// by themselves (IANA 49152-65535). A system service gets a different one
// after each restart, so in that range a listener is matched by its program,
// not its port number.
const DynamicPortStart = 49152

// listenerKey matches a listener by protocol, port, the place it listens
// (listenPlace: an adapter by its name, not its address of the day) and the
// program's name. The program's path is a value of the listener: a different
// program behind the same port shows as a change of it, and is part of the
// listener's ID.
func listenerKey(row map[string]string, n *norm) (key, raw, subject string) {
	proto := map[string]string{"6": "tcp", "17": "udp"}[row["protocol"]]
	if proto == "" {
		proto = "protocol " + row["protocol"]
	}
	port := row["port"]
	if p, err := strconv.Atoi(port); err == nil && p >= DynamicPortStart {
		port = "dynamic port"
	}
	proc := row["process"]
	if proc == "" {
		proc = "unknown process"
	}
	subject = proto + "/" + port + " on " + row["address"] + " (" + proc + ")"
	key = proto + "/" + port + " on " + listenPlace(row["address"], n.adapters) + " (" + proc + ")"
	return key, subject, subject
}

// perUserSuffix is the random tail Windows adds to per-user services
// (CDPUserSvc_1a2b3c); it differs at every sign-in.
var perUserSuffix = regexp.MustCompile(`_[0-9a-fA-F]{4,8}$`)

func serviceKey(row map[string]string, _ *norm) (key, raw, subject string) {
	id := row["id"]
	if id == "" {
		id = perUserSuffix.ReplaceAllString(row["name"], "")
	}
	return id, id, id
}

// entry is one thing in one snapshot: the rows that share a key as read (or,
// for a table with spec.rows, one row).
type entry struct {
	raw     string // the key as read, and for spec.rows the row's place among its twins
	subject string
	vals    map[string][]string // values in their stable form, compared
	shown   map[string][]string // values as read, shown
	row     map[string]string
	rows    []map[string]string
	id      string // the key in an ID, when it is not the stable key (spec.rawID)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// rowKey returns the key a row is matched by, the key as read, and the text
// shown for it.
func rowKey(row map[string]string, sp spec, known bool, n *norm) (key, raw, subject string) {
	switch {
	case sp.keyFn != nil:
		return sp.keyFn(row, n)
	case !known:
		// A table this package has no rule for: the whole row is the key,
		// so it can only be added or removed.
		cols := make([]string, 0, len(row))
		for c := range row {
			cols = append(cols, c)
		}
		sort.Strings(cols)
		parts := make([]string, 0, len(cols))
		for _, c := range cols {
			parts = append(parts, c+"="+row[c])
		}
		key = strings.Join(parts, ", ")
		return key, key, key
	}
	stable := make([]string, 0, len(sp.key))
	read := make([]string, 0, len(sp.key))
	var shown []string
	for _, c := range sp.key {
		v := row[c]
		read = append(read, v)
		if v != "" {
			shown = append(shown, v)
		}
		if f := sp.stable[c]; f != nil {
			v = f(n, v)
		}
		stable = append(stable, v)
	}
	subject = strings.Join(shown, " / ")
	if subject == "" && len(sp.key) > 0 {
		subject = "(entries with no " + sp.key[0] + ")"
	}
	return strings.Join(stable, "\x00"), strings.Join(read, "\x00"), subject
}

// index groups the rows of a table by the key they are matched by. Under one
// key there is an entry for each key as read: the rules of a Store app in two
// versions are two entries under one key. Rows read the same are one entry
// (the same program installed twice), unless the table keeps every row apart
// (spec.rows).
func index(rows []map[string]string, sp spec, known bool, n *norm) map[string][]*entry {
	out := map[string][]*entry{}
	byRaw := map[string]*entry{}
	for _, row := range rows {
		if sp.drop != nil && sp.drop(row) {
			continue
		}
		key, raw, subject := rowKey(row, sp, known, n)
		var e *entry
		if !sp.rows {
			e = byRaw[key+"\x01"+raw]
		}
		if e == nil {
			e = &entry{raw: raw, subject: subject, vals: map[string][]string{}, shown: map[string][]string{}, row: row}
			if sp.rawID {
				e.id = raw
			}
			byRaw[key+"\x01"+raw] = e
			out[key] = append(out[key], e)
		}
		e.rows = append(e.rows, row)
		if !known {
			continue
		}
		for c, v := range row {
			if contains(sp.key, c) || contains(sp.ignore, c) {
				continue
			}
			sv := v
			if f := sp.stable[c]; f != nil {
				sv = f(n, v)
			}
			if !contains(e.vals[c], sv) {
				e.vals[c] = append(e.vals[c], sv)
			}
			if !contains(e.shown[c], v) {
				e.shown[c] = append(e.shown[c], v)
			}
		}
	}
	// Values are kept in a fixed order, so row order never looks like a
	// change. A row kept apart is matched first by everything it holds.
	for _, list := range out {
		for _, e := range list {
			for c := range e.vals {
				sort.Strings(e.vals[c])
			}
			for c := range e.shown {
				sort.Strings(e.shown[c])
			}
			if sp.rows {
				e.raw += "\x01" + e.flat(e.shown)
			}
		}
		sort.SliceStable(list, func(i, j int) bool { return list[i].raw < list[j].raw })
	}
	return out
}

func (e *entry) value(c string) string { return strings.Join(e.vals[c], " | ") }

// flat is a set of values in one line, by column name.
func (e *entry) flat(vals map[string][]string) string {
	cols := make([]string, 0, len(vals))
	for c, v := range vals {
		if strings.Join(v, "") != "" {
			cols = append(cols, c)
		}
	}
	sort.Strings(cols)
	parts := make([]string, 0, len(cols))
	for _, c := range cols {
		parts = append(parts, c+"="+strings.Join(vals[c], " | "))
	}
	return strings.Join(parts, ", ")
}

func (e *entry) describe() string { return e.flat(e.shown) }

// ident is an entry's ID (see Change.ID).
func (sp spec) ident(table, key string, e *entry) string {
	if e.id != "" {
		key = e.id
	}
	parts := []string{table, key}
	for _, c := range sp.id {
		parts = append(parts, e.value(c))
	}
	return strings.Join(parts, "\x00")
}

// pair matches the entries of one key in two snapshots one to one: first
// those read the same, then the rest in order. What is left over was added
// or removed.
func pair(a, b []*entry) (pairs [][2]*entry, added, removed []*entry) {
	used := make([]bool, len(a))
	var restB []*entry
	for _, eb := range b {
		found := false
		for i, ea := range a {
			if !used[i] && ea.raw == eb.raw {
				used[i], found = true, true
				pairs = append(pairs, [2]*entry{ea, eb})
				break
			}
		}
		if !found {
			restB = append(restB, eb)
		}
	}
	var restA []*entry
	for i, ea := range a {
		if !used[i] {
			restA = append(restA, ea)
		}
	}
	for len(restA) > 0 && len(restB) > 0 {
		pairs = append(pairs, [2]*entry{restA[0], restB[0]})
		restA, restB = restA[1:], restB[1:]
	}
	return pairs, restB, restA
}

// differ returns the change between two matched entries, if they differ in
// a compared value. The values shown are those read.
// apart names the columns only one of the two snapshots asked for: see oneAsked.
func differ(table, key string, sp spec, ea, eb *entry, apart func(string) bool) (Change, bool) {
	cols := map[string]bool{}
	for c := range ea.vals {
		cols[c] = true
	}
	for c := range eb.vals {
		cols[c] = true
	}
	var diff []string
	for c := range cols {
		if ea.value(c) != eb.value(c) && !apart(c) {
			diff = append(diff, c)
		}
	}
	if len(diff) == 0 {
		return Change{}, false
	}
	sort.Strings(diff)
	var before, after []string
	for _, c := range diff {
		before = append(before, c+"="+strings.Join(ea.shown[c], " | "))
		after = append(after, c+"="+strings.Join(eb.shown[c], " | "))
	}
	return Change{Table: table, Kind: "changed", Subject: subjectOr(eb.subject, table),
		Before: strings.Join(before, ", "), After: strings.Join(after, ", "),
		ID: sp.ident(table, key, eb), Row: eb.row, Was: ea.row, Rows: eb.rows, WasRows: ea.rows}, true
}

// IDs returns the IDs (see Change.ID) of the rows of one table in a
// snapshot, in the form Compare gives them.
func IDs(s *snapshot.Snapshot, table string) []string {
	if s == nil || skipped[table] || !s.Has(table) {
		return nil
	}
	sp, known := specs[table]
	var out []string
	for k, list := range index(s.Rows(table), sp, known, newNorm(s)) {
		for _, e := range list {
			out = append(out, sp.ident(table, k, e))
		}
	}
	sort.Strings(out)
	return out
}

// oneAsked returns whether only one of two queries names a column. A newer
// whitehat may read more columns of a table than the one before. What they
// hold is then new to whitehat and no change on the computer.
func oneAsked(a, b string) func(column string) bool {
	if a == b {
		return func(string) bool { return false }
	}
	words := func(q string) map[string]bool {
		out := map[string]bool{}
		for _, w := range strings.FieldsFunc(q, func(r rune) bool {
			return r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		}) {
			out[w] = true
		}
		return out
	}
	wa, wb := words(a), words(b)
	return func(c string) bool { return wa[c] != wb[c] }
}

// Compare lists the differences between prev and cur. notCompared names the
// tables that could not be compared because one of the two snapshots lacks
// them or failed to collect them.
func Compare(prev, cur *snapshot.Snapshot) (changes []Change, notCompared []string) {
	names := map[string]bool{}
	for n := range prev.Tables {
		names[n] = true
	}
	for n := range cur.Tables {
		names[n] = true
	}
	tables := make([]string, 0, len(names))
	for n := range names {
		if !skipped[n] {
			tables = append(tables, n)
		}
	}
	sort.Strings(tables)
	// Each side is read in the light of its own snapshot: its adapters'
	// addresses and its installed programs (normalize.go).
	na, nb := newNorm(prev), newNorm(cur)
	if !prev.Has("interface_addresses") || !cur.Has("interface_addresses") {
		// One side could not read its adapters: both sides keep raw addresses,
		// rather than one side's names facing the other's addresses.
		na.adapters, nb.adapters = map[string]string{}, map[string]string{}
	}
	for _, t := range tables {
		if !prev.Has(t) || !cur.Has(t) {
			notCompared = append(notCompared, t)
			continue
		}
		sp, known := specs[t]
		apart := oneAsked(prev.Tables[t].Query, cur.Tables[t].Query)
		a, b := index(prev.Rows(t), sp, known, na), index(cur.Rows(t), sp, known, nb)
		var part []Change
		gone := func(k string, ea *entry) {
			part = append(part, Change{Table: t, Kind: "removed", Subject: subjectOr(ea.subject, t), Before: ea.describe(), ID: sp.ident(t, k, ea), Row: ea.row, Rows: ea.rows})
		}
		for k, lb := range b {
			pairs, added, removed := pair(a[k], lb)
			for _, eb := range added {
				part = append(part, Change{Table: t, Kind: "added", Subject: subjectOr(eb.subject, t), After: eb.describe(), ID: sp.ident(t, k, eb), Row: eb.row, Rows: eb.rows})
			}
			for _, ea := range removed {
				gone(k, ea)
			}
			for _, p := range pairs {
				if c, ok := differ(t, k, sp, p[0], p[1], apart); ok {
					part = append(part, c)
				}
			}
		}
		for k, la := range a {
			if _, ok := b[k]; !ok {
				for _, ea := range la {
					gone(k, ea)
				}
			}
		}
		sort.Slice(part, func(i, j int) bool {
			x, y := part[i], part[j]
			if x.Subject != y.Subject {
				return x.Subject < y.Subject
			}
			if x.Kind != y.Kind {
				return x.Kind < y.Kind
			}
			if x.Before+x.After != y.Before+y.After {
				return x.Before+x.After < y.Before+y.After
			}
			return x.ID < y.ID
		})
		changes = append(changes, part...)
	}
	return changes, notCompared
}

func subjectOr(s, table string) string {
	if s == "" {
		return table
	}
	return s
}

// Line renders a change as one line of plain text.
func (c Change) Line() string {
	switch c.Kind {
	case "added":
		if c.After != "" && c.After != c.Subject {
			return c.Table + ": added " + c.Subject + " (" + c.After + ")"
		}
		return c.Table + ": added " + c.Subject
	case "removed":
		return c.Table + ": removed " + c.Subject
	}
	return c.Table + ": " + c.Subject + " changed from " + c.Before + " to " + c.After
}

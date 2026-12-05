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

	// Row is the current row (the previous one for a removed row), for callers
	// that need more than the text.
	Row map[string]string `json:"-"`
}

// spec says how the rows of one table are matched between two snapshots.
type spec struct {
	key    []string // columns that identify a row; empty means the table has one row
	ignore []string // columns that change by themselves and mean nothing
	keyFn  func(row map[string]string) (key, subject string)
	drop   func(row map[string]string) bool // rows left out of the comparison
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
	"ssh_signins":          true,
	"ssh_sources":          true,
	"reach_defender":       true,
	"reach_security":       true,
	"reach_system":         true,
	"reach_application":    true,
	// Answers to a closer look the agent asked for (collect.Looks): what was
	// running at one moment.
	"look_scripts":   true,
	"look_power":     true,
	"decoys":         true, // the decoy check judges these
	"decoy_reads":    true, // events of the last 30 days; the decoy check judges them
	"decoy_signins":  true,
	"whitehat_alone": true, // whitehat's own record; the overview shows it
	"adb_info":       true, // the tool that read a phone, not the phone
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
	"listening_ports":     {keyFn: listenerKey, ignore: []string{"pid", "family", "port", "protocol", "address", "process"}},
	"users":               {key: []string{"username"}},
	"admins":              {key: []string{"username", "groupname"}},
	"deb_packages":        {key: []string{"name", "arch"}, ignore: []string{"source"}},
	"rpm_packages":        {key: []string{"name", "arch"}},
	"kernel_modules":      {key: []string{"name"}, ignore: []string{"size", "used_by", "status"}},
	"sysctl":              {key: []string{"name"}},
	"services":            {keyFn: serviceKey, ignore: []string{"id", "name", "display_name", "active_state", "sub_state", "status"}},
	"key_files":           {key: []string{"path"}},
	"authorized_keys":     {key: []string{"username", "key_file", "key"}, ignore: []string{"uid"}},
	"disk_encryption":     {key: []string{"name"}},
	"docker_containers":   {key: []string{"name"}, ignore: []string{"id", "status"}},
	"docker_images":       {key: []string{"id"}, ignore: []string{"created", "size_bytes"}},
	"programs":            {key: []string{"name"}, ignore: []string{"install_date", "publisher"}},
	"patches":             {key: []string{"hotfix_id"}, ignore: []string{"description", "installed_on"}},
	"kernel_guard":        {key: []string{"key", "name"}},
	"uac_settings":        {key: []string{"key", "name"}},
	"bitlocker":           {key: []string{"drive_letter"}},
	// Security Center's verdict on User Account Control depends on the session
	// that asks (see uac_settings, which holds the settings themselves).
	"security_center":   {ignore: []string{"user_account_control"}},
	"security_products": {key: []string{"type", "name"}},
	"ssh_server_files":  {key: []string{"path"}},
	"firewall_profiles": {key: []string{"key", "name"}},
	"firewall_rules":    {key: []string{"name", "app_name", "protocol", "local_ports", "remote_addresses", "service_name"}},
	"iptables":          {key: []string{"chain", "target", "protocol", "src_ip", "dst_ip", "dst_port", "iniface"}},
	"firewall_files":    {key: []string{"path"}},
	"mac_firewall":      {},
	"apps":              {key: []string{"name"}, ignore: []string{"bundle_identifier"}},
	"homebrew_packages": {key: []string{"name"}},
	"sip_config":        {key: []string{"config_flag"}},
	"startup_items":     {key: []string{"name", "source", "username"}},
	"scheduled_tasks":   {key: []string{"path"}, ignore: []string{"name"}},
	"crontab":           {key: []string{"path", "command"}},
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

func listenerKey(row map[string]string) (string, string) {
	proto := map[string]string{"6": "tcp", "17": "udp"}[row["protocol"]]
	if proto == "" {
		proto = "protocol " + row["protocol"]
	}
	port := row["port"]
	if n, err := strconv.Atoi(port); err == nil && n >= DynamicPortStart {
		port = "dynamic port"
	}
	proc := row["process"]
	if proc == "" {
		proc = "unknown process"
	}
	subject := proto + "/" + port + " on " + row["address"] + " (" + proc + ")"
	return subject, subject
}

// perUserSuffix is the random tail Windows adds to per-user services
// (CDPUserSvc_1a2b3c); it differs at every sign-in.
var perUserSuffix = regexp.MustCompile(`_[0-9a-fA-F]{4,8}$`)

func serviceKey(row map[string]string) (string, string) {
	id := row["id"]
	if id == "" {
		id = perUserSuffix.ReplaceAllString(row["name"], "")
	}
	return id, id
}

type entry struct {
	subject string
	vals    map[string][]string
	row     map[string]string
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func index(rows []map[string]string, sp spec, known bool) map[string]*entry {
	out := map[string]*entry{}
	for _, row := range rows {
		if sp.drop != nil && sp.drop(row) {
			continue
		}
		var key, subject string
		switch {
		case sp.keyFn != nil:
			key, subject = sp.keyFn(row)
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
			subject = key
		default:
			parts := make([]string, 0, len(sp.key))
			for _, c := range sp.key {
				parts = append(parts, row[c])
			}
			key = strings.Join(parts, "\x00")
			var shown []string
			for _, p := range parts {
				if p != "" {
					shown = append(shown, p)
				}
			}
			subject = strings.Join(shown, " / ")
			if subject == "" && len(sp.key) > 0 {
				subject = "(entries with no " + sp.key[0] + ")"
			}
		}
		e, ok := out[key]
		if !ok {
			e = &entry{subject: subject, vals: map[string][]string{}, row: row}
			out[key] = e
		}
		if !known {
			continue
		}
		for c, v := range row {
			if contains(sp.key, c) || contains(sp.ignore, c) {
				continue
			}
			if !contains(e.vals[c], v) {
				e.vals[c] = append(e.vals[c], v)
			}
		}
	}
	// Two rows with the same key (the same program installed twice) are shown
	// together, in a fixed order, so row order never looks like a change.
	for _, e := range out {
		for c := range e.vals {
			sort.Strings(e.vals[c])
		}
	}
	return out
}

func (e *entry) value(c string) string { return strings.Join(e.vals[c], " | ") }

func (e *entry) describe() string {
	cols := make([]string, 0, len(e.vals))
	for c := range e.vals {
		if e.value(c) != "" {
			cols = append(cols, c)
		}
	}
	sort.Strings(cols)
	parts := make([]string, 0, len(cols))
	for _, c := range cols {
		parts = append(parts, c+"="+e.value(c))
	}
	return strings.Join(parts, ", ")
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
	for _, t := range tables {
		if !prev.Has(t) || !cur.Has(t) {
			notCompared = append(notCompared, t)
			continue
		}
		sp, known := specs[t]
		a, b := index(prev.Rows(t), sp, known), index(cur.Rows(t), sp, known)
		var part []Change
		for k, eb := range b {
			ea, ok := a[k]
			if !ok {
				part = append(part, Change{Table: t, Kind: "added", Subject: subjectOr(eb.subject, t), After: eb.describe(), Row: eb.row})
				continue
			}
			cols := map[string]bool{}
			for c := range ea.vals {
				cols[c] = true
			}
			for c := range eb.vals {
				cols[c] = true
			}
			var diff []string
			for c := range cols {
				if ea.value(c) != eb.value(c) {
					diff = append(diff, c)
				}
			}
			if len(diff) == 0 {
				continue
			}
			sort.Strings(diff)
			var before, after []string
			for _, c := range diff {
				before = append(before, c+"="+ea.value(c))
				after = append(after, c+"="+eb.value(c))
			}
			part = append(part, Change{Table: t, Kind: "changed", Subject: subjectOr(eb.subject, t),
				Before: strings.Join(before, ", "), After: strings.Join(after, ", "), Row: eb.row})
		}
		for k, ea := range a {
			if _, ok := b[k]; !ok {
				part = append(part, Change{Table: t, Kind: "removed", Subject: subjectOr(ea.subject, t), Before: ea.describe(), Row: ea.row})
			}
		}
		sort.Slice(part, func(i, j int) bool {
			if part[i].Subject != part[j].Subject {
				return part[i].Subject < part[j].Subject
			}
			return part[i].Kind < part[j].Kind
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

package charter

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// What whitehat may do on the computer it runs on, as choices the owner
// presses instead of rows the owner types. These rows are the owner's like
// every other; whitehat writes one only on the owner's own press on the
// Settings page, the owner's own answer to the setup program, or the owner's
// own command ("whitehat alone -rules" and "-recommended"), each row to one of
// the fixed values below and to nothing else. Each is written as SetSelfUpdate
// writes its row: on a sealed charter only with the seal's passphrase, the
// changed charter sealed again with it, every other byte as it was, and a
// line in ChangesLog.
//
// What reaches another computer or sends something away (remote_fixes,
// remote_answers, cloud_models, read_secret_contents, scheduled_collection,
// cluster_collector, model_fixes, mcp) and the emergency network cut are not
// here: those stay rows the owner types.

// OwnRule is one such row.
type OwnRule struct {
	Key string
	// On is the value that switches it on, Off the one that switches it off.
	On, Off string
	// Least is a third value it may be set to: auto_actions none, where
	// whitehat only reports and fixes nothing, even at a press.
	Least string
	// Unset is what the charter means when the row is not there.
	Unset string
	// What it lets whitehat do, in words for the page and the commands.
	What string
	// NeedsSafe: it does something only while auto_actions says safe.
	NeedsSafe bool
}

// OwnRules are the rows, in the order the page shows them.
var OwnRules = []OwnRule{
	{Key: "auto_actions", On: "safe", Off: "approve", Least: "none", Unset: "none",
		What: "Switch this computer's basic protections back on by itself when they go off (on Windows: the firewall, Microsoft Defender's real-time protection and User Account Control). Closing unused ports, fixing findings and what you tick further down need this"},
	{Key: "self_repair", On: "alone", Off: "off", Unset: "off",
		What: "Put its own program files and scheduled tasks back when they were changed or are missing, from a release its owner signed"},
	{Key: "live_drill", On: "weekly", Off: "off", Unset: "off",
		What: "Test its alarms and your backup once a week: a harmless test file the antivirus must catch, a switched-off test account the live watch must notice, a test message to your phone, and a small file read back from your backup"},
	{Key: "containment", On: "auto", Off: "allowed", Unset: "off",
		What: "Block, for 7 days, an address this computer talks with that a public list of attackers' servers names"},
	{Key: "unused_ports", On: "close", Off: "off", Unset: "off", NeedsSafe: true,
		What: "Close to other computers a port nobody has connected to for 30 days. Never one for reaching this computer from another: SSH, Remote Desktop, VNC and Windows remote management wait for your press"},
	{Key: "finding_fixes", On: "alone", Off: "off", Unset: "off", NeedsSafe: true,
		What: "Apply what \"Fix all\" applies: the built-in fix of each open finding of medium severity or worse that can be undone or installs an update. Never a fix that removes something for good, and never for a finding you expect"},
}

// Recommended are the rows the setup program's one question switches on:
// what whitehat may do by itself without much to lose.
var Recommended = []string{"auto_actions", "self_repair", "live_drill", "containment", "unused_ports"}

// OwnRuleOf is the OwnRule of a key.
func OwnRuleOf(key string) (OwnRule, bool) {
	for _, o := range OwnRules {
		if o.Key == key {
			return o, true
		}
	}
	return OwnRule{}, false
}

// IsOn says whether the rules say o's On value.
func (o OwnRule) IsOn(r Rules) bool { return ownValue(&r, o.Key) == o.On }

// Value is the row's value in r.
func (o OwnRule) Value(r Rules) string { return ownValue(&r, o.Key) }

func (o OwnRule) takes(v string) bool {
	return v != "" && (v == o.On || v == o.Off || v == o.Least)
}

func ownValue(r *Rules, key string) string {
	if p := ownField(key)(r); p != nil {
		return *p
	}
	return ""
}

func ownField(key string) func(*Rules) *string {
	return func(r *Rules) *string {
		switch key {
		case "auto_actions":
			return &r.AutoActions
		case "self_repair":
			return &r.SelfRepair
		case "live_drill":
			return &r.LiveDrill
		case "containment":
			return &r.Containment
		case "unused_ports":
			return &r.UnusedPorts
		case "finding_fixes":
			return &r.FindingFixes
		}
		return nil
	}
}

// RecommendedOn says whether every recommended row is on, and decided
// whether the owner has said anything about them yet: a row of them other
// than auto_actions is there, or auto_actions says safe. The charter init
// writes says auto_actions: approve (none before 0.3.68) and has none of the others.
func RecommendedOn(r Rules) (on, decided bool) {
	on = true
	for _, k := range Recommended {
		o, _ := OwnRuleOf(k)
		on = on && o.IsOn(r)
		decided = decided || k != "auto_actions" && r.Raw[k] != ""
	}
	return on, decided || r.AutoActions == "safe"
}

// Ticks turns switches into the values SetOwnRules writes: a switch that
// is on gets its row's On value where the row does not say it yet, and one
// that is off its Off value where the row says On. With record, a switch
// that is off also writes its row where the row is not there and Off means
// what the missing row means, so that the owner's "no" is kept without
// changing anything (the setup program's question is then not put to them
// again as if it never was).
func Ticks(r Rules, on map[string]bool, record bool) map[string]string {
	want := map[string]string{}
	for k, yes := range on {
		o, ok := OwnRuleOf(k)
		switch {
		case !ok:
			want[k] = "?" // SetOwnRules says it is no such row
		case yes && !o.IsOn(r):
			want[k] = o.On
		case !yes && o.IsOn(r):
			want[k] = o.Off
		case !yes && record && r.Raw[k] == "" && o.Off == o.Unset:
			want[k] = o.Off
		}
	}
	return want
}

// SetOwnRules writes the rows of OwnRules that want names, each to the value
// it gives, which must be one of the row's own; a row that already says it
// is left as it is. The rows are written one at a time, in an order in which
// each step leaves a valid charter. auto_actions set to anything but safe
// also switches off what needs safe: finding_fixes and the names of
// auto_actions_also. by says where the owner did it; pass is the passphrase
// of the seal, needed only when the charter is sealed. It returns the rows
// it changed, also when a later row could not be written.
func SetOwnRules(path string, asked map[string]string, by, pass string, now time.Time) ([]string, error) {
	want := map[string]string{}
	for k, v := range asked {
		o, ok := OwnRuleOf(k)
		if !ok {
			return nil, fmt.Errorf("%q is not a row whitehat may set; the rows it may are those of what it does on this computer", k)
		}
		if !o.takes(v) {
			return nil, fmt.Errorf("%s can be set to %s here, not to %q", k, o.values(), v)
		}
		want[k] = v
	}
	c, err := Load(path)
	if err != nil {
		return nil, err
	}
	r := c.Rules
	safeAfter := r.AutoActions == "safe"
	if v, ok := want["auto_actions"]; ok {
		safeAfter = v == "safe"
	}
	if !safeAfter && r.AutoActions == "safe" {
		// What needs auto_actions: safe goes first, or the charter in
		// between would not be valid.
		if r.RemoteFixes == "alone" {
			return nil, errors.New("your charter lets whitehat act alone on other hosts (remote_fixes: alone), which needs auto_actions: safe. Change that row yourself first; nothing was changed")
		}
		if r.FindingFixes == "alone" {
			want["finding_fixes"] = "off"
		}
	}
	if want["finding_fixes"] == "alone" && !safeAfter {
		return nil, errors.New("fixing findings by itself needs whitehat to act by itself too (auto_actions: safe); nothing was changed")
	}
	type step struct{ key, value string }
	var steps []step
	add := func(key string) {
		o, _ := OwnRuleOf(key)
		if v, ok := want[key]; ok && (v != o.Value(r) || r.Raw[key] == "" && v == o.Unset) {
			steps = append(steps, step{key, v})
		}
	}
	if safeAfter {
		add("auto_actions") // first: the rows after it may need it
	}
	for _, o := range OwnRules[1:] {
		add(o.Key)
	}
	if !safeAfter {
		if r.AutoActions == "safe" && len(r.AutoAlso) > 0 {
			steps = append(steps, step{"auto_actions_also", "none"})
		}
		add("auto_actions") // last, once nothing needs safe
	}
	var changed []string
	for _, s := range steps {
		var rw row
		if s.key == "auto_actions_also" {
			rw = row{key: s.key, re: alsoRowRe, get: func(r *Rules) string { return alsoWord(r.AutoAlso) }, clear: func(r *Rules) { r.AutoAlso = nil }, withPass: true}
		} else {
			get, empty := word(ownField(s.key))
			rw = row{key: s.key, re: rowRe(s.key), get: get, clear: empty, withPass: true}
			if o, _ := OwnRuleOf(s.key); r.Raw[s.key] == "" && s.value == o.Unset {
				// The row is written though it means what its absence did:
				// get would read the same before and after.
				rw.get = rawOr(s.key, get)
			}
		}
		if err := setRow(path, rw, s.value, by, pass, now); err != nil {
			return changed, err
		}
		changed = append(changed, s.key)
	}
	return changed, nil
}

func (o OwnRule) values() string {
	if o.Least != "" {
		return o.Least + ", " + o.Off + " or " + o.On
	}
	return o.Off + " or " + o.On
}

// rawOr reads a row as written, "" when it is not there, so that writing a
// row that only says what its absence meant counts as a change.
func rawOr(key string, get func(*Rules) string) func(*Rules) string {
	return func(r *Rules) string {
		if r.Raw[key] == "" {
			return ""
		}
		return get(r)
	}
}

func rowRe(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^\s*\|\s*` + regexp.QuoteMeta(key) + `\s*\|`)
}

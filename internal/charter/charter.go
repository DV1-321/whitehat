// Package charter reads an environment charter: a Markdown file that a person
// owns and edits, with a small front-matter block and fixed tables that the
// agent reads. The prose is for people; only the tables bind the agent.
package charter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"whitehat/internal/seal"
	"whitehat/internal/wording"

	"whitehat/internal/safefile"
)

// Charter is the parsed form of CHARTER.md.
type Charter struct {
	Path   string
	SHA256 string
	// Seal is what the check of the owner's seal found (internal/seal). When
	// it is broken, Load has already set every rule that allows a change to
	// its most careful value.
	Seal seal.Status
	// FromSeal: the seal is broken and this is the charter as it was sealed,
	// not the file as it is now.
	FromSeal    bool
	Meta        map[string]string
	Environment string
	Owner       string
	Hosts       []Host
	Jewels      []Jewel
	Listeners   []Listener
	Rules       Rules
}

// Host is one machine the agent watches.
type Host struct {
	Name        string
	Role        string
	OS          string // windows, linux, debian, ubuntu, proxmox, macos, android, ios, kubernetes
	Criticality string // critical, high, medium, low
	Collector   string // osquery, adb (Android only), k8s (a cluster only), none
	Notes       string
	// Address is an IPv4 address the owner wrote in the charter. It is used
	// only for hosts that cannot report their own addresses (phones, and any
	// host without a collector): it tells "whitehat scan" where to look.
	Address string
	// SSH is where the owner reaches this host, as user@host. It is used only
	// to send a fix there when the remote_fixes rule allows it.
	SSH string
}

// tailnet4 is the carrier-grade NAT range Tailscale hands out.
var tailnet4 = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// ScanOnly reports whether nothing can be installed on this kind of host, so
// the only view of it is a network scan from another machine.
func (h Host) ScanOnly() bool { return (h.OS == "android" || h.OS == "ios") && h.Collector != "adb" }

// RunsWhitehat reports whether whitehat itself could be installed on this
// host and say so in its inventories: not on a phone or a cluster, and not on
// a host that nothing is collected from.
func (h Host) RunsWhitehat() bool {
	switch h.OS {
	case "android", "ios", "kubernetes":
		return false
	}
	return h.Collector != "none"
}

// Blank reports whether the environment folder env has no charter yet: none
// is there, or an empty file.
func Blank(env string) bool {
	b, err := os.ReadFile(filepath.Join(env, "CHARTER.md"))
	return os.IsNotExist(err) || err == nil && strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")) == ""
}

// FollowsNobody reports whether self_update says follow while no other host
// of the charter could run a release first, so that whitehat would wait for
// good. local is the host this computer is, or "" when that is not known:
// one of them is then taken to be this computer.
func (c *Charter) FollowsNobody(local string) bool {
	if c.Rules.SelfUpdate != "follow" {
		return false
	}
	others := 0
	for _, h := range c.Hosts {
		if h.RunsWhitehat() && h.Name != local {
			others++
		}
	}
	if local == "" {
		others--
	}
	return others < 1
}

// Jewel is something the owner asked the agent to guard closely.
type Jewel struct {
	ID     string
	Host   string
	Kind   string // kernel, encrypted-volume, tunnel, key-files, service, data
	Target string
	Why    string
}

// Listener is a network port the owner expects to be open.
type Listener struct {
	Host    string
	Port    int
	Proto   string // tcp, udp
	Bind    string // any, loopback, tailnet, lan, or an address
	Service string
	Why     string
}

// Rules are the agent's standing orders.
type Rules struct {
	AutoActions        string
	ReadSecretContents string
	MinOsquery         string
	MaxSnapshotAgeDays int
	EPSSThreshold      float64
	MSRCMonths         int
	// LogRetentionDays is how long dated reports, snapshots and watch alerts
	// are kept before "whitehat trim" removes them (see internal/trim).
	LogRetentionDays int
	// EmergencyIsolation is "off" (the default), "allowed" or "auto". When
	// allowed, a person may tell whitehat to cut the computer it runs on off
	// the network ("whitehat isolate"). With auto, the live watch ("whitehat
	// watch") may also do that by itself when it sees two or more different
	// signs of an attack on that computer.
	EmergencyIsolation string
	// ScheduledCollection is "off" (the default), "daily" or "hosts". With
	// daily, a scheduled task a person registered once may run the read-only
	// collector on the computer it is on ("whitehat collect -scheduled"). With
	// off, that run refuses, and every collection is started by a person.
	// With hosts, that and one thing more: a round of the agent may read
	// another Windows host of this charter again when its inventory is more
	// than a day old, through the SSH access of the person whose task runs the
	// round, to the address in the host's ssh column. Reading changes nothing.
	ScheduledCollection string
	// RemoteFixes is "off" (the default), "ssh" or "alone". With ssh, a person
	// may tell whitehat to apply a fix on another host of this charter, through
	// that person's own SSH access to the address in the host's ssh column.
	// With off, whitehat only ever changes the computer it runs on. With
	// alone, that and one thing more: what whitehat may put right alone on the
	// computer it runs on (auto_actions: safe and auto_actions_also) it may put
	// right alone on the other Windows hosts too, over that same access.
	RemoteFixes string
	// ModelFixes is "off" (the default) or "approve". With approve, a local
	// model may pick a built-in fix for a finding that has none of its own; it
	// runs only after a person has read that exact command and approved it.
	ModelFixes string
	// CloudModels names the model services on the internet that whitehat may
	// ask, with the person's own key: none (the default, written "off"), or
	// some of CloudProviders, such as "groq, anthropic". What such a model
	// reads is drawn from the inventories, so it leaves this network.
	CloudModels []string
	// ShareDecisions is "off" (the default) or "pool". With pool, "whitehat
	// pool sync" may write the owner's decisions in general form (no host,
	// user, address or note) into a folder shared with people the owner
	// trusts, and read theirs (see internal/pool).
	ShareDecisions string
	// RemoteView is "off" (the default) or "tailnet". With tailnet, "whitehat
	// view" may serve the overview, without any button, on this computer's
	// Tailscale address to the owner's other devices (see internal/view).
	RemoteView string
	// RemoteAnswers is "off" (the default) or "questions". With questions,
	// the page "whitehat view" serves may also take the owner's yes or no to
	// the questions whitehat asks (internal/brief), and nothing else. It needs
	// remote_view: tailnet. With "fixes", that and one thing more: under a
	// finding whose built-in fix needs no approval at the computer (one on
	// another host over the owner's SSH access, or one that runs as the owner)
	// the page carries a Fix this. A fix that needs administrator rights on
	// the computer whitehat runs on is never started from that page: Windows
	// asks for those at the computer, and nothing answers that for the owner.
	RemoteAnswers string
	// MCP is "off" (the default) or "read". With read, "whitehat mcp" answers
	// an AI client's questions about this environment over a pipe: findings,
	// the agent's list, case files, notes on a CVE, lookups in the collected
	// inventories. It has no tool that changes anything (see internal/mcp).
	// What it shows goes wherever that client's model runs.
	MCP string
	// Notifications is "off" (the default) or "urgent". With urgent, a round
	// of the agent and the live watch may send one short message of fixed
	// words to the one address the owner set with "whitehat notify -to" (see
	// internal/notify). Nothing read from a host is in a message.
	Notifications string
	// Containment is "off" (the default), "allowed" or "auto". When allowed, a
	// person may tell whitehat to block one address at the firewall of the
	// computer it runs on ("whitehat contain", internal/contain). With auto,
	// the live watch also blocks by itself an address this computer is talking
	// with that a list of known attacker addresses names (internal/badaddr):
	// only that one address, never one inside the home network or one the
	// charter names, and a person can undo it as any other block. The address
	// a connection came from can be forged, so nothing else is blocked alone.
	Containment string
	// LiveDrill is "off" (the default) or "weekly". With weekly, whitehat's
	// hourly task with administrator rights tests once a week whether its
	// alarms work: it leaves the antivirus test file where the antivirus
	// should catch it, adds and removes a switched-off test account the live
	// watch should notice, and sends a test phone message it then looks for.
	// It removes what it made and says which link did not work.
	LiveDrill string
	// UnusedPorts is "off" (the default) or "close". With close, whitehat may
	// block by itself, at this computer's firewall, the incoming connections to
	// a port that nothing connected to for 30 days, as one press of "Fix this"
	// would, and a person can undo it the same way. It needs auto_actions: safe.
	UnusedPorts string
	// DecoyPort is "off" (the default) or "listen". With listen, "whitehat
	// decoyport" may listen on this computer's private addresses, on ports from
	// a compiled-in list, and write down who connects (internal/decoyport).
	DecoyPort string
	// ClusterCollector is "off" (the default) or "update". With update, a
	// round of the agent may move whitehat's own collector inside a cluster
	// (deploy/k8s-collector) to the image of the whitehat that runs the round,
	// with the kubectl access of the person whose task runs the round. It
	// changes the image of that one CronJob and nothing else in the cluster.
	ClusterCollector string
	// SelfRepair is "off" (the default) or "alone". With alone, whitehat's
	// hourly task with administrator rights may put the published files of the
	// installed release back when its own program files differ from them: it
	// downloads that release's setup program, checks it against the list of
	// hashes the release's owner signed, and runs it. It also gives one of
	// whitehat's own scheduled tasks the command, or lets it run on battery, as
	// the scripts of the release register it (cmd/whitehat/retask.go). With off
	// it only says so, and a person starts the repair.
	SelfRepair string
	// SelfUpdate is "off" (the default), "alone" or "follow". With alone,
	// whitehat's hourly task with administrator rights installs whitehat's own
	// newer releases by itself: only one whose list of hashes its owner signed,
	// and it puts the version before it back when the new one does not work
	// here. With follow it waits until another host of this charter has run that
	// release for two hours without trouble. With off the overview only says that a
	// newer release exists. It is about whitehat's own program files only, so
	// it stands on its own: auto_actions may say anything.
	SelfUpdate string
	// FindingFixes is "off" (the default) or "alone". With alone, whitehat
	// applies by itself the built-in fix of an open finding of medium severity
	// or worse, where that fix would start at one press of "Fix this": one that
	// can be undone, or that installs an update. A fix that removes something
	// for good still waits for the owner. It needs auto_actions: safe; on
	// another host it also needs remote_fixes: alone. Every such fix is in the
	// log, is said on the overview, and is tried at most three times.
	FindingFixes string
	// AutoAnswers is "off" (the default) or "alike". With alike, a finding the
	// owner answered "I expect this" three times in a row, each confirmed at
	// this computer, is set aside when it shows something more, as "always
	// expect this here" would: never a critical one, a sign of compromise, or a
	// finding about someone acting on the host, and never one more severe than
	// when it was answered. The overview lists what was set aside so.
	AutoAnswers string
	// AutoAlso names controls, from AlsoAllowed only, that whitehat may also
	// put right alone on the computer it runs on. It needs auto_actions: safe.
	AutoAlso []string
	Raw      map[string]string
}

// CollectsAlone reports whether whitehat may collect the computer it runs on
// without a person starting it.
func (r Rules) CollectsAlone() bool {
	return r.ScheduledCollection == "daily" || r.ScheduledCollection == "hosts"
}

// ReadsHosts reports whether a round may read the other hosts again over SSH.
func (r Rules) ReadsHosts() bool { return r.ScheduledCollection == "hosts" }

// FixesRemote reports whether a fix may be applied on another host over SSH.
func (r Rules) FixesRemote() bool { return r.RemoteFixes == "ssh" || r.RemoteFixes == "alone" }

// FixesFindings reports whether whitehat may apply the built-in fix of an
// open finding by itself.
func (r Rules) FixesFindings() bool { return r.FindingFixes == "alone" && r.AutoActions == "safe" }

// RemoteAlone reports whether whitehat may put right alone, on the other
// hosts, what it may put right alone on the computer it runs on.
func (r Rules) RemoteAlone() bool { return r.RemoteFixes == "alone" && r.AutoActions == "safe" }

// AnswersAway reports whether the page for the owner's other devices may take
// a yes or a no to whitehat's questions, and FixesAway whether it may also
// start a fix that needs no approval at the computer.
func (r Rules) AnswersAway() bool {
	return r.RemoteAnswers == "questions" || r.RemoteAnswers == "fixes"
}
func (r Rules) FixesAway() bool { return r.RemoteAnswers == "fixes" }

// ContainAllowed reports whether a person may block one address, and
// ContainsAlone whether the live watch may block a known attacker address by
// itself.
func (r Rules) ContainAllowed() bool {
	return r.Containment == "allowed" || r.Containment == "auto"
}
func (r Rules) ContainsAlone() bool { return r.Containment == "auto" }

// ClosesUnused reports whether whitehat may block incoming connections to an
// unused port by itself.
func (r Rules) ClosesUnused() bool { return r.UnusedPorts == "close" && r.AutoActions == "safe" }

// IsolationAllowed reports whether a person may use the emergency stop.
func (r Rules) IsolationAllowed() bool {
	return r.EmergencyIsolation == "allowed" || r.EmergencyIsolation == "auto"
}

var (
	validOS          = set("windows", "linux", "debian", "ubuntu", "proxmox", "macos", "android", "ios", "kubernetes")
	validCrit        = set("critical", "high", "medium", "low")
	validKinds       = set("kernel", "encrypted-volume", "tunnel", "key-files", "service", "data")
	validCollectors  = set("osquery", "adb", "k8s", "none")
	validProtos      = set("tcp", "udp")
	sshDestRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z0-9][A-Za-z0-9._-]{0,253}$`)
	sshUserRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostNameRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	jewelIDRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	separatorCellRe  = regexp.MustCompile(`^:?-{3,}:?$`)
	knownRuleKeys    = set("auto_actions", "read_secret_contents", "min_osquery_version", "max_snapshot_age_days", "epss_threshold", "msrc_months", "emergency_isolation", "log_retention_days", "scheduled_collection", "remote_fixes", "model_fixes", "cloud_models", "share_decisions", "remote_view", "remote_answers", "auto_actions_also", "mcp", "notifications", "containment", "decoy_port", "cluster_collector", "self_repair", "self_update", "finding_fixes", "auto_answers", "live_drill", "unused_ports")
	osqueryVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

// AlsoAllowed is every control the owner can add to what whitehat does alone
// (rule auto_actions_also). It is fixed here: no finding, feed, model or page
// adds to it. internal/remediate marks the same controls, and AlsoList
// (share.go) describes them.
var AlsoAllowed = set("defender-signatures", "windows-updates", "program-updates", "choco-updates", "maker-updates", "scoop-updates", "npm-updates", "linux-updates", "smb1-off", "guest-off")

// Updates is the names of AlsoAllowed that install or fetch updates, in the
// order of AlsoList: what "whitehat alone -allow updates" and the box "Manage
// all updates" name at once.
var Updates = []string{"defender-signatures", "windows-updates", "program-updates", "choco-updates", "maker-updates", "scoop-updates", "npm-updates", "linux-updates"}

// AsYou is the names of Updates whose updater lives in the account's own
// folder: whitehat runs them as that account, never with administrator
// rights, from the task "whitehat updates as you".
var AsYou = set("scoop-updates", "npm-updates")

// CloudProviders is every model service on the internet the rule
// cloud_models may name, in the order internal/llm lists them (a test there
// keeps the two in step). "claude" is taken for anthropic.
var CloudProviders = []string{"groq", "openrouter", "openai", "github", "anthropic"}

// cloudList reads the value of cloud_models: "off", or provider names
// separated by commas or spaces.
func cloudList(v string) ([]string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "off" || v == "" {
		return nil, nil
	}
	known := set(CloudProviders...)
	var out []string
	seen := map[string]bool{}
	for _, n := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
		if n == "claude" {
			n = "anthropic"
		}
		if !known[n] {
			return nil, fmt.Errorf("cloud_models must be off or names from: %s (%q is not one)", strings.Join(CloudProviders, ", "), n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// AllowsCloud reports whether the rule cloud_models names provider.
func (r Rules) AllowsCloud(provider string) bool {
	for _, n := range r.CloudModels {
		if n == provider {
			return true
		}
	}
	return false
}

// alsoNames is AlsoList's names, for messages.
func alsoNames() string {
	var n []string
	for _, a := range AlsoList {
		n = append(n, a.ID)
	}
	return strings.Join(n, ", ")
}

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// ValidSSH reports whether s can be a host's ssh column: user@host, where the
// host is a name, an IPv4 address or an IPv6 address written plainly, as ssh
// takes it: without brackets, and without the part after a "%" that names a
// network card. Neither half can start with "-", so the value can never be
// read as an option of the ssh program.
func ValidSSH(s string) bool {
	if sshDestRe.MatchString(s) {
		return true
	}
	user, host, ok := strings.Cut(s, "@")
	if !ok || !sshUserRe.MatchString(user) {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is6() && a.Zone() == ""
}

// Load reads and validates a charter file.
func Load(path string) (*Charter, error) {
	// The seal is checked against the file, and the file is read here. Both
	// must have seen the same bytes: a file swapped in between would otherwise
	// be read as the owner's word under a seal that vouches for another.
	for try := 0; ; try++ {
		c, err := loadOnce(path)
		if err != nil || !c.Seal.Sealed || c.FromSeal || c.Seal.CharterSHA == c.SHA256 {
			return c, err
		}
		if try >= 2 {
			c.Seal.Broken = append(c.Seal.Broken, "CHARTER.md kept changing while it was read")
			careful(c)
			return c, nil
		}
	}
}

// careful sets every rule that allows a change, or sends something out, to
// its most careful value.
func careful(c *Charter) {
	c.Rules.AutoActions, c.Rules.AutoAlso = "none", nil
	c.Rules.EmergencyIsolation, c.Rules.RemoteFixes, c.Rules.ModelFixes, c.Rules.ShareDecisions = "off", "off", "off", "off"
	c.Rules.Containment, c.Rules.DecoyPort, c.Rules.CloudModels = "off", "off", nil
	c.Rules.RemoteView, c.Rules.RemoteAnswers, c.Rules.MCP = "off", "off", "off"
	c.Rules.ClusterCollector, c.Rules.SelfRepair, c.Rules.SelfUpdate = "off", "off", "off"
	c.Rules.FindingFixes, c.Rules.AutoAnswers = "off", "off"
	c.Rules.LiveDrill, c.Rules.UnusedPorts = "off", "off"
}

func loadOnce(path string) (*Charter, error) {
	b, err := safefile.Read(path, 64<<20)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("there is no charter at %s. Is -env the right folder? A new one is started with: whitehat init -env <folder>", path)
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")) == "" {
		return nil, fmt.Errorf("the charter at %s is empty. Fill it with a starter for this computer: whitehat init -env <folder>", path)
	}
	c, err := Parse(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sum := sha256.Sum256(b)
	c.Path = path
	c.SHA256 = hex.EncodeToString(sum[:])
	// A sealed charter is the owner's word only while it is the one the owner
	// signed (internal/seal). One that is not is ignored: what is returned is
	// the charter as it was sealed, from the copy the seal vouches for. When
	// that copy is gone too, every rule that allows a change reads as its
	// most careful value, whatever the file says.
	seal.Note(filepath.Dir(path)) // a run with administrator rights remembers the newest seal
	c.Seal = seal.Check(filepath.Dir(path))
	if c.Seal.Tripped() {
		if text, ok := seal.SealedCharter(filepath.Dir(path)); ok {
			if sealed, err := Parse(string(text)); err == nil {
				sum := sha256.Sum256(text)
				sealed.Path, sealed.SHA256, sealed.Seal, sealed.FromSeal = path, hex.EncodeToString(sum[:]), c.Seal, true
				return sealed, nil
			}
		}
		careful(c)
	}
	return c, nil
}

// table is one Markdown table with its header names and the line of each row.
type table struct {
	header []string
	rows   [][]string
	lines  []int
}

// Parse validates the charter text and returns every problem it finds at once.
func Parse(text string) (*Charter, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")

	var problems []string
	bad := func(line int, format string, a ...any) {
		problems = append(problems, fmt.Sprintf("line %d: %s", line, fmt.Sprintf(format, a...)))
	}

	c := &Charter{Meta: map[string]string{}}
	i := 0
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		closed := false
		for i = 1; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if l == "---" {
				closed = true
				i++
				break
			}
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				bad(i+1, "front matter line must be 'key: value'")
				continue
			}
			c.Meta[strings.TrimSpace(strings.ToLower(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
		if !closed {
			return nil, fmt.Errorf("front matter starting on line 1 is not closed with ---")
		}
	}
	c.Environment = c.Meta["environment"]
	c.Owner = c.Meta["owner"]
	if c.Environment == "" {
		bad(1, "front matter needs 'environment: <name>'")
	}

	tables := map[string]*table{}
	section, sectionLine := "", 0
	inComment := false
	for ; i < len(lines); i++ {
		raw := lines[i]
		l := strings.TrimSpace(raw)
		if inComment {
			if strings.Contains(l, "-->") {
				inComment = false
			}
			continue
		}
		if strings.HasPrefix(l, "<!--") {
			if !strings.Contains(l, "-->") {
				inComment = true
			}
			continue
		}
		if strings.HasPrefix(l, "## ") {
			section = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(l, "## ")))
			sectionLine = i + 1
			continue
		}
		if !strings.HasPrefix(l, "|") || section == "" {
			continue
		}
		if _, seen := tables[section]; seen {
			bad(i+1, "section %q has more than one table; only one is allowed", section)
			for i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "|") {
				i++
			}
			continue
		}
		t := &table{header: lowerAll(splitRow(l))}
		if i+1 >= len(lines) || !isSeparator(lines[i+1]) {
			bad(i+1, "table in section %q needs a separator row (|---|---|) under its header", section)
		} else {
			i++
		}
		for i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "|") {
			i++
			row := splitRow(strings.TrimSpace(lines[i]))
			if len(row) != len(t.header) {
				bad(i+1, "row has %d cells but the header has %d", len(row), len(t.header))
				continue
			}
			t.rows = append(t.rows, row)
			t.lines = append(t.lines, i+1)
		}
		tables[section] = t
		// A table under a heading that is one of whitehat's but for a slip
		// of the hand would be left out without a word, and its rules with it.
		if meant := misspelled(section); meant != "" {
			bad(sectionLine, "the heading %q is not one whitehat reads, so its table is left out. Did you mean \"## %s\"?", "## "+section, meant)
		}
	}

	// Hosts are required; everything else is optional.
	if t, ok := tables["hosts"]; !ok {
		bad(1, "missing '## Hosts' section with a table")
	} else {
		col := need(t, &problems, "hosts", "host", "os", "criticality")
		seen := map[string]bool{}
		for r, row := range t.rows {
			h := Host{
				Name:        strings.ToLower(get(row, col, "host")),
				Role:        get(row, col, "role"),
				OS:          strings.ToLower(get(row, col, "os")),
				Criticality: strings.ToLower(get(row, col, "criticality")),
				Collector:   strings.ToLower(get(row, col, "collector")),
				Notes:       get(row, col, "notes"),
				Address:     strings.TrimSpace(get(row, col, "address")),
				SSH:         strings.TrimSpace(get(row, col, "ssh")),
			}
			if h.Collector == "" {
				h.Collector = "osquery"
				if h.ScanOnly() {
					h.Collector = "none"
				}
				if h.OS == "kubernetes" {
					h.Collector = "k8s"
				}
			}
			ln := t.lines[r]
			switch {
			case !hostNameRe.MatchString(h.Name):
				bad(ln, "host name %q must be lowercase letters, digits, '.', '_' or '-'", h.Name)
			case seen[h.Name]:
				bad(ln, "host %q is listed twice", h.Name)
			}
			seen[h.Name] = true
			if !validOS[h.OS] {
				bad(ln, "host %q: os %q is not one of windows, linux, debian, ubuntu, proxmox, macos, android, ios, kubernetes", h.Name, h.OS)
			}
			if !validCrit[h.Criticality] {
				bad(ln, "host %q: criticality %q is not one of critical, high, medium, low", h.Name, h.Criticality)
			}
			if !validCollectors[h.Collector] {
				bad(ln, "host %q: collector %q is not one of osquery, adb, k8s, none", h.Name, h.Collector)
			}
			switch {
			case h.OS == "android" && h.Collector == "osquery":
				bad(ln, "host %q: osquery does not run on android; its collector is adb (you connect it by cable) or none", h.Name)
			case h.OS == "ios" && h.Collector != "none":
				bad(ln, "host %q: nothing can be installed on ios, so its collector must be none", h.Name)
			case h.Collector == "adb" && h.OS != "android":
				bad(ln, "host %q: collector adb is only for android", h.Name)
			case h.Collector == "k8s" && h.OS != "kubernetes":
				bad(ln, "host %q: collector k8s is only for a cluster (os kubernetes)", h.Name)
			case h.OS == "kubernetes" && h.Collector != "k8s" && h.Collector != "none":
				bad(ln, "host %q: a cluster is read by the collector k8s, from a pod inside it (see docs/K8S.md), or by none", h.Name)
			case h.OS == "kubernetes" && (h.SSH != "" || h.Address != ""):
				bad(ln, "host %q: a cluster has no ssh or address column; the computers it runs on are hosts of their own", h.Name)
			}
			if h.SSH != "" && !ValidSSH(h.SSH) {
				bad(ln, "host %q: ssh %q must look like user@host, where the host is a name, an IPv4 address or an IPv6 address (without brackets, and without a %% part)", h.Name, h.SSH)
			}
			if h.Address != "" {
				ip := net.ParseIP(h.Address).To4()
				switch {
				case ip == nil:
					bad(ln, "host %q: address %q is not an IPv4 address", h.Name, h.Address)
				case !ip.IsPrivate() && !tailnet4.Contains(ip):
					bad(ln, "host %q: address %s is a public address; only private and tailnet addresses are allowed", h.Name, h.Address)
				case h.Collector == "osquery":
					bad(ln, "host %q: an address is only for hosts with collector none or adb; other hosts report their own", h.Name)
				default:
					h.Address = ip.String()
				}
			}
			c.Hosts = append(c.Hosts, h)
		}
		if len(c.Hosts) == 0 {
			bad(1, "the Hosts table has no rows")
		}
	}
	hostOK := map[string]bool{}
	for _, h := range c.Hosts {
		hostOK[h.Name] = true
	}

	if t, ok := tables["crown jewels"]; ok {
		col := need(t, &problems, "crown jewels", "id", "host", "kind", "target")
		seen := map[string]bool{}
		for r, row := range t.rows {
			j := Jewel{
				ID:     strings.ToLower(get(row, col, "id")),
				Host:   strings.ToLower(get(row, col, "host")),
				Kind:   strings.ToLower(get(row, col, "kind")),
				Target: get(row, col, "target"),
				Why:    get(row, col, "why"),
			}
			ln := t.lines[r]
			if !jewelIDRe.MatchString(j.ID) || seen[j.ID] {
				bad(ln, "crown jewel id %q must be unique, lowercase letters, digits, '.', '_' or '-'", j.ID)
			}
			seen[j.ID] = true
			if !hostOK[j.Host] {
				bad(ln, "crown jewel %q: host %q is not in the Hosts table", j.ID, j.Host)
			}
			if !validKinds[j.Kind] {
				bad(ln, "crown jewel %q: kind %q is not one of kernel, encrypted-volume, tunnel, key-files, service, data", j.ID, j.Kind)
			}
			if j.Target == "" {
				bad(ln, "crown jewel %q needs a target", j.ID)
			}
			c.Jewels = append(c.Jewels, j)
		}
	}

	if t, ok := tables["expected listeners"]; ok {
		col := need(t, &problems, "expected listeners", "host", "port", "proto")
		for r, row := range t.rows {
			ln := t.lines[r]
			port, err := strconv.Atoi(get(row, col, "port"))
			if err != nil || port < 1 || port > 65535 {
				bad(ln, "port %q must be a number from 1 to 65535", get(row, col, "port"))
				continue
			}
			l := Listener{
				Host:    strings.ToLower(get(row, col, "host")),
				Port:    port,
				Proto:   strings.ToLower(get(row, col, "proto")),
				Bind:    strings.ToLower(get(row, col, "bind")),
				Service: get(row, col, "service"),
				Why:     get(row, col, "why"),
			}
			if l.Bind == "" {
				l.Bind = "any"
			}
			if !hostOK[l.Host] {
				bad(ln, "listener host %q is not in the Hosts table", l.Host)
			}
			if !validProtos[l.Proto] {
				bad(ln, "proto %q must be tcp or udp", l.Proto)
			}
			c.Listeners = append(c.Listeners, l)
		}
	}

	c.Rules = Rules{
		AutoActions:         "none",
		ReadSecretContents:  "never",
		MinOsquery:          "5.23.1",
		MaxSnapshotAgeDays:  7,
		EPSSThreshold:       0.10,
		MSRCMonths:          6,
		LogRetentionDays:    30,
		EmergencyIsolation:  "off",
		ScheduledCollection: "off",
		RemoteFixes:         "off",
		ClusterCollector:    "off",
		SelfRepair:          "off",
		SelfUpdate:          "off",
		FindingFixes:        "off",
		AutoAnswers:         "off",
		ModelFixes:          "off",
		ShareDecisions:      "off",
		RemoteView:          "off",
		RemoteAnswers:       "off",
		MCP:                 "off",
		Notifications:       "off",
		Containment:         "off",
		DecoyPort:           "off",
		LiveDrill:           "off",
		UnusedPorts:         "off",
		Raw:                 map[string]string{},
	}
	if t, ok := tables["rules"]; ok {
		col := need(t, &problems, "rules", "rule", "value")
		for r, row := range t.rows {
			k := strings.ToLower(get(row, col, "rule"))
			v := strings.TrimSpace(get(row, col, "value"))
			ln := t.lines[r]
			if !knownRuleKeys[k] {
				bad(ln, "unknown rule %q", k)
				continue
			}
			// The last of two rows would win, and a person reads the first:
			// "none" at the top and "safe" further down must not pass.
			// The same value twice changes nothing and is let through.
			if was, twice := c.Rules.Raw[k]; twice && !strings.EqualFold(was, v) {
				bad(ln, "rule %q is listed twice, with %q and with %q; keep one row", k, was, v)
				continue
			}
			c.Rules.Raw[k] = v
			switch k {
			case "auto_actions":
				c.Rules.AutoActions = strings.ToLower(v)
			case "read_secret_contents":
				c.Rules.ReadSecretContents = strings.ToLower(v)
			case "min_osquery_version":
				c.Rules.MinOsquery = v
				if !osqueryVersionRe.MatchString(v) {
					bad(ln, "min_osquery_version %q must look like 5.24.1", v)
				}
			case "max_snapshot_age_days":
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 90 {
					bad(ln, "max_snapshot_age_days must be 1 to 90")
				}
				c.Rules.MaxSnapshotAgeDays = n
			case "epss_threshold":
				f, err := strconv.ParseFloat(v, 64)
				if err != nil || !(f > 0 && f <= 1) { // also refuses NaN
					bad(ln, "epss_threshold must be a number above 0 and at most 1")
				}
				c.Rules.EPSSThreshold = f
			case "emergency_isolation":
				c.Rules.EmergencyIsolation = strings.ToLower(v)
				if v := c.Rules.EmergencyIsolation; v != "off" && v != "allowed" && v != "auto" {
					bad(ln, "emergency_isolation must be off, allowed or auto")
				}
			case "scheduled_collection":
				c.Rules.ScheduledCollection = strings.ToLower(v)
				if v := c.Rules.ScheduledCollection; v != "off" && v != "daily" && v != "hosts" {
					bad(ln, "scheduled_collection must be off, daily or hosts")
				}
			case "remote_fixes":
				c.Rules.RemoteFixes = strings.ToLower(v)
				if v := c.Rules.RemoteFixes; v != "off" && v != "ssh" && v != "alone" {
					bad(ln, "remote_fixes must be off, ssh or alone")
				}
			case "self_repair":
				c.Rules.SelfRepair = strings.ToLower(v)
				if v := c.Rules.SelfRepair; v != "off" && v != "alone" {
					bad(ln, "self_repair must be off or alone")
				}
			case "self_update":
				c.Rules.SelfUpdate = strings.ToLower(v)
				if v := c.Rules.SelfUpdate; v != "off" && v != "alone" && v != "follow" {
					bad(ln, "self_update must be off, alone or follow")
				}
			case "finding_fixes":
				c.Rules.FindingFixes = strings.ToLower(v)
				if v := c.Rules.FindingFixes; v != "off" && v != "alone" {
					bad(ln, "finding_fixes must be off or alone")
				}
			case "auto_answers":
				c.Rules.AutoAnswers = strings.ToLower(v)
				if v := c.Rules.AutoAnswers; v != "off" && v != "alike" {
					bad(ln, "auto_answers must be off or alike")
				}
			case "cluster_collector":
				c.Rules.ClusterCollector = strings.ToLower(v)
				if v := c.Rules.ClusterCollector; v != "off" && v != "update" {
					bad(ln, "cluster_collector must be off or update")
				}
			case "model_fixes":
				c.Rules.ModelFixes = strings.ToLower(v)
				if v := c.Rules.ModelFixes; v != "off" && v != "approve" {
					bad(ln, "model_fixes must be off or approve")
				}
			case "cloud_models":
				names, err := cloudList(v)
				if err != nil {
					bad(ln, "%v", err)
				}
				c.Rules.CloudModels = names
			case "share_decisions":
				c.Rules.ShareDecisions = strings.ToLower(v)
				if v := c.Rules.ShareDecisions; v != "off" && v != "pool" {
					bad(ln, "share_decisions must be off or pool")
				}
			case "remote_view":
				c.Rules.RemoteView = strings.ToLower(v)
				if v := c.Rules.RemoteView; v != "off" && v != "tailnet" {
					bad(ln, "remote_view must be off or tailnet")
				}
			case "auto_actions_also":
				c.Rules.AutoAlso = nil
				for _, id := range strings.Split(strings.ToLower(v), ",") {
					id = strings.TrimSpace(id)
					switch {
					case id == "" || id == "none":
					case !AlsoAllowed[id]:
						bad(ln, "auto_actions_also: %q cannot be added; only these can: %s", id, alsoNames())
					default:
						c.Rules.AutoAlso = append(c.Rules.AutoAlso, id)
					}
				}
			case "remote_answers":
				c.Rules.RemoteAnswers = strings.ToLower(v)
				if v := c.Rules.RemoteAnswers; v != "off" && v != "questions" && v != "fixes" {
					bad(ln, "remote_answers must be off, questions or fixes")
				}
			case "mcp":
				c.Rules.MCP = strings.ToLower(v)
				if v := c.Rules.MCP; v != "off" && v != "read" {
					bad(ln, "mcp must be off or read")
				}
			case "notifications":
				c.Rules.Notifications = strings.ToLower(v)
				if v := c.Rules.Notifications; v != "off" && v != "urgent" {
					bad(ln, "notifications must be off or urgent")
				}
			case "containment":
				c.Rules.Containment = strings.ToLower(v)
				if v := c.Rules.Containment; v != "off" && v != "allowed" && v != "auto" {
					bad(ln, "containment must be off, allowed or auto")
				}
			case "live_drill":
				c.Rules.LiveDrill = strings.ToLower(v)
				if v := c.Rules.LiveDrill; v != "off" && v != "weekly" {
					bad(ln, "live_drill must be off or weekly")
				}
			case "unused_ports":
				c.Rules.UnusedPorts = strings.ToLower(v)
				if v := c.Rules.UnusedPorts; v != "off" && v != "close" {
					bad(ln, "unused_ports must be off or close")
				}
			case "decoy_port":
				c.Rules.DecoyPort = strings.ToLower(v)
				if v := c.Rules.DecoyPort; v != "off" && v != "listen" {
					bad(ln, "decoy_port must be off or listen")
				}
			case "msrc_months":
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 24 {
					bad(ln, "msrc_months must be 1 to 24")
				}
				c.Rules.MSRCMonths = n
			case "log_retention_days":
				n, err := strconv.Atoi(v)
				if err != nil || n < 7 || n > 3650 {
					bad(ln, "log_retention_days must be 7 to 3650")
				}
				c.Rules.LogRetentionDays = n
			}
		}
	}
	// The vow is enforced in code, not only in prose.
	// none: whitehat only recommends. approve: it may apply a fix from its
	// fixed catalogue when a person asks. safe: it may also apply those fixes
	// unattended. Anything else is refused, so a typo cannot widen it.
	switch c.Rules.AutoActions {
	case "none", "approve", "safe":
	default:
		bad(1, "auto_actions must be 'none', 'approve' or 'safe' (see docs/HARDENING.md); 'none' means whitehat only recommends")
	}
	if len(c.Rules.AutoAlso) > 0 && c.Rules.AutoActions != "safe" {
		bad(1, "auto_actions_also adds to what whitehat does alone, so it needs auto_actions: safe")
	}
	if c.Rules.RemoteFixes == "alone" && c.Rules.AutoActions != "safe" {
		bad(1, "remote_fixes: alone lets whitehat act alone on the other hosts, so it needs auto_actions: safe")
	}
	if c.Rules.FindingFixes == "alone" && c.Rules.AutoActions != "safe" {
		bad(1, "finding_fixes: alone lets whitehat apply the fixes of findings by itself, so it needs auto_actions: safe")
	}
	if c.Rules.RemoteAnswers != "off" && c.Rules.RemoteView != "tailnet" {
		bad(1, "remote_answers: %s needs remote_view: tailnet, the page the answers are given on", c.Rules.RemoteAnswers)
	}
	if c.Rules.ReadSecretContents != "never" {
		bad(1, "read_secret_contents must be 'never': the agent may read file metadata, never key or secret contents")
	}

	if len(problems) > 0 {
		if _, ok := tables["hosts"]; !ok && c.Environment == "" {
			// Not a charter with mistakes but a file that was never one.
			problems = append(problems, "This does not look like a charter yet. A starter for this computer is written by: whitehat init -env <folder>  (an example is in the README under \"The charter\")")
		}
		return nil, fmt.Errorf("charter has %s:\n  %s", wording.Count(len(problems), "problem", "problems"), strings.Join(problems, "\n  "))
	}
	return c, nil
}

// Host returns the host entry by name.
func (c *Charter) Host(name string) (Host, bool) {
	for _, h := range c.Hosts {
		if h.Name == name {
			return h, true
		}
	}
	return Host{}, false
}

// JewelsFor lists the crown jewels on a host, optionally of one kind.
func (c *Charter) JewelsFor(host, kind string) []Jewel {
	var out []Jewel
	for _, j := range c.Jewels {
		if j.Host == host && (kind == "" || j.Kind == kind) {
			out = append(out, j)
		}
	}
	return out
}

// Expected reports whether the charter expects a listener on host:port/proto.
func (c *Charter) Expected(host string, port int, proto string) (Listener, bool) {
	for _, l := range c.Listeners {
		if l.Host == host && l.Port == port && l.Proto == proto {
			return l, true
		}
	}
	return Listener{}, false
}

func splitRow(l string) []string {
	l = strings.TrimSpace(l)
	l = strings.TrimPrefix(l, "|")
	l = strings.TrimSuffix(l, "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(l); i++ {
		if l[i] == '\\' && i+1 < len(l) && l[i+1] == '|' {
			cur.WriteByte('|')
			i++
			continue
		}
		if l[i] == '|' {
			cells = append(cells, cleanCell(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(l[i])
	}
	return append(cells, cleanCell(cur.String()))
}

func cleanCell(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`") {
		s = s[1 : len(s)-1]
	}
	return s
}

func isSeparator(l string) bool {
	cells := splitRow(strings.TrimSpace(l))
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		if !separatorCellRe.MatchString(c) {
			return false
		}
	}
	return true
}

func lowerAll(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strings.ToLower(v)
	}
	return out
}

func need(t *table, problems *[]string, section string, cols ...string) map[string]int {
	idx := map[string]int{}
	for i, h := range t.header {
		idx[h] = i
	}
	for _, c := range cols {
		if _, ok := idx[c]; !ok {
			*problems = append(*problems, fmt.Sprintf("section %q: table needs a %q column", section, c))
		}
	}
	return idx
}

func get(row []string, col map[string]int, name string) string {
	i, ok := col[name]
	if !ok || i >= len(row) {
		return ""
	}
	return row[i]
}

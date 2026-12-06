package collect

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/snapshot"
)

// A few settings of a Linux host live in text files that osquery has no table
// for (its augeas table could read them, and any other file with them, so it
// stays off the allowlist). The collector reads these files itself, the way
// built.go reads program files:
//
//   - the paths are the four below and the one of rootVolumeTable, fixed here; nothing at run time, and
//     nothing a file says, can add one. An Include in sshd_config that points
//     anywhere else is noted and never followed;
//   - a path that is not a regular file (a link, a device) is refused, and so
//     is a file over configBytes or a folder with more than configFiles files;
//   - of a file only the values of the keywords named below are kept, and of a
//     value only a word from a fixed list ("yes", "no", "drop", a number).
//     Anything else is written as "other". No line of a file reaches the
//     snapshot.
//
// What this does not prove: these are the files, not the running server. A
// server started with other options, or not reloaded since a file changed,
// can do something else.
const (
	sshdMain    = "/etc/ssh/sshd_config"
	sshdDropDir = "/etc/ssh/sshd_config.d"
	ufwDefaults = "/etc/default/ufw"
	aptConfDir  = "/etc/apt/apt.conf.d"
	// The kernel's own name for a device-mapper volume, /sys/block/dm-N/dm/uuid
	// with N a number: one line, no secret in it.
	dmBefore = "/sys/block/dm-"
	dmAfter  = "/dm/uuid"
	dmDevice = "/dev/dm-"

	// configBytes bounds one file, configFiles the files of one folder.
	configBytes = 256 << 10
	configFiles = 100

	configSource = "config-files"
	// ConfigAbout says, for "whitehat collect -list", what this step reads.
	ConfigAbout = "sshd_config, ufw_defaults, apt_periodic: a few settings that only a text file holds\n  whitehat reads these files itself, for reading only: /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*.conf, /etc/default/ufw, /etc/apt/apt.conf.d/*.\n  It keeps the values of PasswordAuthentication, KbdInteractiveAuthentication (or ChallengeResponseAuthentication), UsePAM, AuthenticationMethods,\n  PermitRootLogin, PermitEmptyPasswords, PermitUserEnvironment, DEFAULT_INPUT_POLICY and APT::Periodic::Unattended-Upgrade, each only as words\n  from a fixed list, and no other text of a file. Linux.\n  root_volume: for a system on a device-mapper volume, whether that volume is an LVM logical volume, read from /sys/block/dm-N/dm/uuid\n  for that one volume and kept as the word \"lvm\" or \"other\". Linux."

	// The assessment reads from this text whether the collector kept UsePAM
	// and the keywords that go with it; a test holds the word in place.
	sshdQuery = "the values of PasswordAuthentication, KbdInteractiveAuthentication (or its old name ChallengeResponseAuthentication), UsePAM, AuthenticationMethods, PermitRootLogin, PermitEmptyPasswords and PermitUserEnvironment in " + sshdMain + " and " + sshdDropDir + "/*.conf, in the order sshd reads them; no other text of a file"
	ufwQuery  = "the value of DEFAULT_INPUT_POLICY in " + ufwDefaults + "; no other text of the file"
	dmQuery   = "whether " + dmBefore + "N" + dmAfter + ", for the volume the root file system is on, starts with LVM-; nothing else of it"
	aptQuery  = "the values of APT::Periodic::Unattended-Upgrade in " + aptConfDir + "/*, in the order apt reads them; no other text of a file"

	// The keyword of a row that says a file or folder could not be used; its
	// value is one of the words below.
	configProblem = "problem"
)

// ConfigPaths is every place this step may look at: two files, the files
// directly inside two folders, and one line the kernel writes about the volume
// the system is on. A test fails the build when the code below
// names or reads anything else.
var ConfigPaths = []string{sshdMain, sshdDropDir + "/*.conf", ufwDefaults, aptConfDir + "/*", dmBefore + "*" + dmAfter}

// sshdKeywords are the settings of sshd_config whose values are kept, and
// sshdValues the values that are kept as they are.
// A keyword is written under the name it stands for here: sshd takes
// ChallengeResponseAuthentication as another name of
// KbdInteractiveAuthentication, one setting, so the first of either wins.
var sshdKeywords = map[string]string{
	"passwordauthentication": "passwordauthentication", "permitrootlogin": "permitrootlogin", "permitemptypasswords": "permitemptypasswords", "permituserenvironment": "permituserenvironment",
	"kbdinteractiveauthentication": sshdKbd, "challengeresponseauthentication": sshdKbd, "usepam": "usepam", sshdMethods: sshdMethods,
}

const (
	sshdKbd     = "kbdinteractiveauthentication"
	sshdMethods = "authenticationmethods"
	// sshdLists bounds the lists of one AuthenticationMethods line, and the
	// methods of one list.
	sshdLists = 16
)

var sshdValues = map[string]bool{"yes": true, "no": true, "prohibit-password": true, "without-password": true, "forced-commands-only": true}

// sshdMethodNames are the sign-in methods OpenSSH knows, and "any".
var sshdMethodNames = map[string]bool{"any": true, "publickey": true, "password": true, "keyboard-interactive": true, "hostbased": true, "gssapi-with-mic": true, "none": true}

// methodLists writes the value of AuthenticationMethods from fixed words
// only: the lists, separated by spaces, each a row of method names separated
// by commas ("publickey,password keyboard-interactive"). What follows a colon
// (the device of keyboard-interactive, "pam" for one) is dropped, and a name
// OpenSSH does not have becomes "other". A line with too many lists or
// methods is "other" as a whole.
func methodLists(args []string) string {
	if len(args) == 0 || len(args) > sshdLists {
		return "other"
	}
	lists := make([]string, len(args))
	for i, arg := range args {
		methods := strings.Split(strings.ToLower(arg), ",")
		if len(methods) > sshdLists {
			return "other"
		}
		for j, m := range methods {
			m, _, _ = strings.Cut(m, ":")
			if !sshdMethodNames[m] {
				m = "other"
			}
			methods[j] = m
		}
		lists[i] = strings.Join(methods, ",")
	}
	return strings.Join(lists, " ")
}

// plainName says whether a file name is one a "*" in a folder stands for: no
// folder in it, and no leading dot.
func plainName(n string) bool {
	return n != "" && !strings.HasPrefix(n, ".") && !strings.ContainsAny(n, "/\\\x00")
}

// configAllowed is the gate every read goes through.
func configAllowed(p string) bool {
	switch p {
	case sshdMain, sshdDropDir, ufwDefaults, aptConfDir:
		return true
	}
	dir, name := path.Split(p)
	switch dir {
	case sshdDropDir + "/":
		return plainName(name) && strings.HasSuffix(name, ".conf")
	case aptConfDir + "/":
		return plainName(name)
	}
	if n, ok := strings.CutPrefix(p, dmBefore); ok {
		n, ok = strings.CutSuffix(n, dmAfter)
		return ok && dmNumber(n)
	}
	return false
}

// dmNumber says whether n is the number of a device-mapper volume: one to
// five digits and nothing else.
func dmNumber(n string) bool {
	if n == "" || len(n) > 5 {
		return false
	}
	for _, r := range n {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// configReader is the only thing in this file that touches the disk.
type configReader struct {
	root string   // "" on a host; a test puts a folder of its own here
	seen []string // every path asked for, allowed or not
}

func (c *configReader) real(p string) (string, bool) {
	c.seen = append(c.seen, p)
	if !configAllowed(p) {
		return "", false
	}
	return filepath.Join(c.root, filepath.FromSlash(p)), true
}

func problemOf(err error) string {
	if os.IsNotExist(err) {
		return "missing"
	}
	return "unreadable"
}

// file returns the text of one file, or why it was not read: "missing",
// "unreadable", "not-regular" or "too-big".
func (c *configReader) file(p string) ([]byte, string) {
	name, ok := c.real(p)
	if !ok {
		return nil, "unreadable"
	}
	before, err := os.Lstat(name)
	if err != nil {
		return nil, problemOf(err)
	}
	if !before.Mode().IsRegular() {
		return nil, "not-regular"
	}
	if before.Size() > configBytes {
		return nil, "too-big"
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, problemOf(err)
	}
	defer f.Close()
	// The file that was opened must be the one that was looked at: a link put
	// there in between is refused.
	if now, err := f.Stat(); err != nil || !now.Mode().IsRegular() || !os.SameFile(before, now) {
		return nil, "not-regular"
	}
	b, err := io.ReadAll(io.LimitReader(f, configBytes+1))
	if err != nil {
		return nil, "unreadable"
	}
	if len(b) > configBytes {
		return nil, "too-big"
	}
	return b, ""
}

// dir lists the plain files of one folder whose names end in suffix, in name
// order, or says why not: "missing", "unreadable", "not-regular", "too-many".
func (c *configReader) dir(p, suffix string) ([]string, string) {
	name, ok := c.real(p)
	if !ok {
		return nil, "unreadable"
	}
	st, err := os.Lstat(name)
	if err != nil {
		return nil, problemOf(err)
	}
	if !st.IsDir() {
		return nil, "not-regular"
	}
	entries, err := os.ReadDir(name)
	if err != nil {
		return nil, "unreadable"
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); plainName(n) && strings.HasSuffix(n, suffix) && !e.IsDir() {
			out = append(out, n)
		}
	}
	if len(out) > configFiles {
		return nil, "too-many"
	}
	sort.Strings(out)
	return out, ""
}

func configTable(query string, start time.Time, rows []map[string]string) snapshot.Table {
	if rows == nil {
		rows = []map[string]string{}
	}
	return snapshot.Table{Source: configSource, Query: query, Rows: rows, Millis: time.Since(start).Milliseconds()}
}

// sshdLine splits one line of sshd_config into its keyword, in lower case,
// and its arguments. A keyword may be followed by spaces or by one "=", an
// argument may stand in double quotes, and "#" starts a comment.
func sshdLine(line string) (keyword string, args []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), nil
	}
	keyword = strings.ToLower(line[:i])
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t")
	for rest != "" {
		switch rest[0] {
		case '#':
			return keyword, args
		case '"':
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				return keyword, append(args, rest[1:])
			}
			args = append(args, rest[1:1+end])
			rest = rest[end+2:]
		default:
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			args = append(args, rest[:end])
			rest = rest[end:]
		}
		rest = strings.TrimLeft(rest, " \t")
	}
	return keyword, args
}

// sshdDropGlob says whether an Include names exactly the drop-in files this
// step reads. sshd takes a path without a leading slash as inside /etc/ssh.
func sshdDropGlob(arg string) bool {
	if !strings.HasPrefix(arg, "/") {
		arg = "/etc/ssh/" + arg
	}
	return arg == sshdDropDir+"/*.conf"
}

// narrower joins the Match block a line stands in with the one the file was
// included from: "" for every sign-in, "all" for a block that says "Match
// all", "some" for a block that holds for some sign-ins only.
func narrower(outer, inner string) string {
	switch {
	case outer == "some" || inner == "some":
		return "some"
	case outer == "all" || inner == "all":
		return "all"
	}
	return ""
}

// sshdTable reads sshd_config the way sshd does and writes one row for each
// time one of the keywords above is set, in the order sshd meets them: the
// drop-in files stand where the main file's Include line is, in name order.
// sshd uses the first value it meets, so the order is what decides. A Match
// block ends with the file it is in.
//
// Rows: seq (the order), file, keyword, value, match ("" outside a Match
// block, "all" inside "Match all", "some" inside any other). Besides those
// keywords: keyword "include" with value "dropins" or "elsewhere" (an Include
// of anything else, which is not followed), and keyword "problem" with value
// "missing", "unreadable", "not-regular", "too-big", "too-many" or
// "byte-order-mark" for a file or folder that could not be used.
// KbdInteractiveAuthentication stands for ChallengeResponseAuthentication too,
// and the value of AuthenticationMethods is written by methodLists.
func sshdTable(c *configReader) snapshot.Table {
	start := time.Now()
	var rows []map[string]string
	emit := func(file, keyword, value, match string) {
		rows = append(rows, map[string]string{"seq": strconv.Itoa(len(rows) + 1), "file": file, "keyword": keyword, "value": value, "match": match})
	}
	var walk func(file string, text []byte, main bool, outer string)
	walk = func(file string, text []byte, main bool, outer string) {
		// sshd does not skip a byte order mark: it takes the first line as a
		// keyword it does not know and refuses the whole configuration. What
		// such a file says is then not what any server uses, so it is not read.
		if strings.HasPrefix(string(text), "\xef\xbb\xbf") {
			emit(file, configProblem, "byte-order-mark", "")
			return
		}
		block := ""
		for _, line := range strings.Split(string(text), "\n") {
			keyword, args := sshdLine(line)
			in := narrower(outer, block)
			switch {
			case keyword == "match":
				block = "some"
				if len(args) == 1 && strings.EqualFold(args[0], "all") {
					block = "all"
				}
			case keyword == "include":
				for _, arg := range args {
					if !main || !sshdDropGlob(arg) {
						emit(file, "include", "elsewhere", in)
						continue
					}
					emit(file, "include", "dropins", in)
					names, problem := c.dir(sshdDropDir, ".conf")
					if problem != "" && problem != "missing" {
						emit(sshdDropDir, configProblem, problem, "")
					}
					for _, n := range names {
						p := sshdDropDir + "/" + n
						switch body, problem := c.file(p); problem {
						case "":
							walk(p, body, false, in)
						case "missing": // gone since the folder was listed
						default:
							emit(p, configProblem, problem, "")
						}
					}
				}
			case sshdKeywords[keyword] == sshdMethods:
				emit(file, sshdMethods, methodLists(args), in)
			case sshdKeywords[keyword] != "":
				value := "other"
				if len(args) == 1 && sshdValues[strings.ToLower(args[0])] {
					value = strings.ToLower(args[0])
				}
				emit(file, sshdKeywords[keyword], value, in)
			}
		}
	}
	if body, problem := c.file(sshdMain); problem != "" {
		emit(sshdMain, configProblem, problem, "")
	} else {
		walk(sshdMain, body, true, "")
	}
	return configTable(sshdQuery, start, rows)
}

// ufwTable reads which default UFW has for incoming traffic. The file is a
// list of shell assignments, so the last one counts. One row: keyword
// "default_input_policy" with value "drop", "reject", "accept", "other" or
// "unset"; or a problem row as in sshdTable.
func ufwTable(c *configReader) snapshot.Table {
	start := time.Now()
	body, problem := c.file(ufwDefaults)
	if problem != "" {
		return configTable(ufwQuery, start, []map[string]string{{"file": ufwDefaults, "keyword": configProblem, "value": problem}})
	}
	value := "unset"
	for _, line := range strings.Split(string(body), "\n") {
		name, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(name) != "DEFAULT_INPUT_POLICY" {
			continue
		}
		v, _, _ = strings.Cut(v, "#")
		switch v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)); v {
		case "drop", "reject", "accept":
			value = v
		default:
			value = "other"
		}
	}
	return configTable(ufwQuery, start, []map[string]string{{"file": ufwDefaults, "keyword": "default_input_policy", "value": value}})
}

// aptReads says whether apt reads a file of apt.conf.d: its name has no
// extension or the extension "conf", and only letters, digits, "-", "_", ".".
func aptReads(name string) bool {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	i := strings.LastIndexByte(name, '.')
	return i < 0 || name[i+1:] == "conf"
}

const aptUnattended = "apt::periodic::unattended-upgrade"

// aptSettings walks one apt configuration file and calls set for every value
// given to a name, with the name written out in full and in lower case
// ("apt::periodic::unattended-upgrade"), whether the file writes it on one
// line or as nested blocks. directive is called for a "#include" or "#clear"
// line, which this step does not follow.
func aptSettings(text string, set func(name, value string), directive func(word string)) {
	var scope []string
	pending := ""
	lineStart := true
	for i := 0; i < len(text); {
		ch := text[i]
		switch {
		case ch == '\n':
			lineStart = true
			i++
			continue
		case ch == ' ' || ch == '\t' || ch == '\r':
			i++
			continue
		case ch == '#' && lineStart, ch == '/' && strings.HasPrefix(text[i:], "//"):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				end = len(text) - i
			}
			if word := strings.ToLower(text[i : i+end]); strings.HasPrefix(word, "#include") {
				directive("include")
			} else if strings.HasPrefix(word, "#clear") {
				directive("clear")
			}
			i += end
			continue
		case ch == '/' && strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return
			}
			i += end + 4
		case ch == '"':
			end := strings.IndexByte(text[i+1:], '"')
			if end < 0 {
				return
			}
			if pending != "" {
				set(strings.ToLower(strings.Join(append(append([]string{}, scope...), pending), "::")), text[i+1:i+1+end])
			}
			pending = ""
			i += end + 2
		case ch == '{':
			scope = append(scope, pending)
			pending = ""
			i++
		case ch == '}':
			if len(scope) > 0 {
				scope = scope[:len(scope)-1]
			}
			pending = ""
			i++
		case ch == ';':
			pending = ""
			i++
		default:
			end := strings.IndexAny(text[i:], " \t\r\n{};\"")
			if end < 0 {
				end = len(text) - i
			}
			pending = text[i : i+end]
			i += end
		}
		lineStart = false
	}
}

// aptTable reads whether apt is told to install updates by itself. apt reads
// the files of apt.conf.d in name order and a later value replaces an earlier
// one, so the last row counts. Rows: seq, file, keyword
// "apt::periodic::unattended-upgrade", value (a number of days, "always" or
// "other"); keyword "directive" with value "include" or "clear" for a line
// that pulls in another file or empties a setting, neither of which is
// followed; or a problem row as in sshdTable. /etc/apt/apt.conf itself, which
// apt reads first, is not read.
func aptTable(c *configReader) snapshot.Table {
	start := time.Now()
	var rows []map[string]string
	emit := func(file, keyword, value string) {
		rows = append(rows, map[string]string{"seq": strconv.Itoa(len(rows) + 1), "file": file, "keyword": keyword, "value": value})
	}
	names, problem := c.dir(aptConfDir, "")
	if problem != "" {
		emit(aptConfDir, configProblem, problem)
	}
	for _, n := range names {
		if !aptReads(n) {
			continue
		}
		p := aptConfDir + "/" + n
		body, problem := c.file(p)
		if problem == "missing" {
			continue
		}
		if problem != "" {
			emit(p, configProblem, problem)
			continue
		}
		aptSettings(string(body), func(name, value string) {
			if name != aptUnattended {
				return
			}
			v := strings.ToLower(strings.TrimSpace(value))
			if n, err := strconv.Atoi(v); v != "always" && (err != nil || n < 0 || len(v) > 4) {
				v = "other"
			}
			emit(p, aptUnattended, v)
		}, func(word string) { emit(p, "directive", word) })
	}
	return configTable(aptQuery, start, rows)
}

// rootVolumeTable says what kind of device-mapper volume the root file system
// is on. osquery names the volume (/dev/dm-N) and not what made it; the
// kernel does, in one line: "LVM-" and two ids for a logical volume of LVM,
// "CRYPT-" for an encrypted volume, and so on. devices are the names the list
// of mounts gives for the root file system. Only a name of the form /dev/dm-N
// is used, and of it only the number.
//
// Rows: none when the root file system is not on such a volume; else one, with
// device and kind: "lvm", "other", or why the line was not read ("missing",
// "unreadable", "not-regular", "too-big").
func rootVolumeTable(c *configReader, devices []string) snapshot.Table {
	start := time.Now()
	for _, dev := range devices {
		n, ok := strings.CutPrefix(dev, dmDevice)
		if !ok || !dmNumber(n) {
			continue
		}
		kind := "other"
		if body, problem := c.file(dmBefore + n + dmAfter); problem != "" {
			kind = problem
		} else if strings.HasPrefix(string(body), "LVM-") {
			kind = "lvm"
		}
		return configTable(dmQuery, start, []map[string]string{{"device": dmDevice + n, "kind": kind}})
	}
	return configTable(dmQuery, start, nil)
}

// rootDevices are the names the collected list of mounts gives for the root
// file system.
func rootDevices(s *snapshot.Snapshot) []string {
	var out []string
	for _, m := range s.Tables["root_mount"].Rows {
		if m["path"] == "/" {
			out = append(out, m["device_alias"], m["device"])
		}
	}
	return out
}

// configTables reads all of it. The names are the snapshot's table names.
func configTables(c *configReader) map[string]snapshot.Table {
	return map[string]snapshot.Table{"sshd_config": sshdTable(c), "ufw_defaults": ufwTable(c), "apt_periodic": aptTable(c)}
}

// configHere says whether this collection is of the Linux machine it runs on,
// with the full pack: only then are the files here the host's own.
func configHere(opt Options) bool {
	here := runtime.GOOS
	return opt.Queries == nil && here == linux && opt.Platform == linux
}

// configNote is the progress line for one collection.
func configNote(tables map[string]snapshot.Table) string {
	return fmt.Sprintf("%d settings from sshd_config, %d from ufw, %d from apt", len(tables["sshd_config"].Rows), len(tables["ufw_defaults"].Rows), len(tables["apt_periodic"].Rows))
}

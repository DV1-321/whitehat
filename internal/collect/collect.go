// Package collect runs the fixed query pack through a one-shot osquery shell
// and writes a snapshot. Nothing stays running afterwards: there is no daemon,
// no listening socket, no extension API, no remote configuration, and the only
// queries that can run are the ones compiled into this binary.
package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/decoy"
	"whitehat/internal/hostname"
	"whitehat/internal/snapshot"
	"whitehat/internal/winps"
	"whitehat/internal/wording"
)

// Options control one collection run.
type Options struct {
	OsqueryPath   string        // osqueryi, or osqueryd (run with -S)
	Host          string        // name used in the charter
	Timeout       time.Duration // per query
	AptSimulation bool          // Debian/Ubuntu only: list pending upgrades with apt-get -s
	MinOsquery    string        // refuse older osquery
	AllowUnsafe   bool          // run even if the osquery binary could be replaced by a non-admin
	Version       string        // collector version
	Platform      string        // override for tests; defaults to runtime.GOOS
	Stderr        io.Writer     // progress messages
	// Queries replaces the platform's full pack. Only the live watch sets it,
	// to LivePack: a subset that is also compiled in.
	Queries []Query
	// Looks names the closer looks to add to this collection (looks.go). A name
	// that is not in the compiled-in list, or not for this platform, is an error.
	Looks []string
	// DecoyList overrides where the list of planted decoy files is read from
	// (tests). Default: decoy.ListPath().
	DecoyList string
	// NoBuilt leaves out the reading of program files (built.go).
	NoBuilt bool
}

// DefaultMinOsquery is the oldest osquery the collector will run. 5.23.1 fixed
// CVE-2026-54001 (Windows authenticode table) and CVE-2026-46388 (carver temp files).
const DefaultMinOsquery = "5.23.1"

var versionRe = regexp.MustCompile(`version\s+(\d+\.\d+\.\d+)`)

// Test hooks for workDir.
var (
	ownDir     = admindir.Dir
	ownEnsure  = admindir.Ensure
	ownProblem = admindir.Problem
)

// WorkDir makes a new folder for work that nobody else may meddle with; the
// caller removes it. name says whose it is.
func WorkDir(name string) (string, error) { return workDir(runtime.GOOS, isElevated(), name) }

// workDir makes the folder osquery works in: its (empty) configuration is
// there, and whatever it writes while it runs. The drill works in one too.
//
// On Windows a run with administrator rights has the same temporary folder as
// every program the person runs without them, and such a program could swap
// the configuration between whitehat writing it and osquery reading it. So an
// elevated run works in the folder only administrators write. Elsewhere, and
// without those rights, it is a temporary folder private to the account.
func workDir(platform string, elevated bool, name string) (string, error) {
	if platform != "windows" || !elevated {
		return os.MkdirTemp("", "whitehat-"+name+"-")
	}
	base := ownDir()
	if base == "" {
		return "", errors.New("the folder only administrators write is not known, so there is no safe place to work in")
	}
	if err := ownEnsure(base); err != nil {
		return "", fmt.Errorf("the folder only administrators write could not be made ready: %w", err)
	}
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		return "", err
	}
	if why := ownProblem(work); why != "" {
		return "", fmt.Errorf("refusing to work in %s: %s", work, why)
	}
	return os.MkdirTemp(work, name+"-")
}

// Run collects a snapshot.
func Run(ctx context.Context, opt Options) (*snapshot.Snapshot, error) {
	if opt.Platform == "" {
		opt.Platform = runtime.GOOS
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 90 * time.Second
	}
	if opt.MinOsquery == "" {
		opt.MinOsquery = DefaultMinOsquery
	}
	if opt.Stderr == nil {
		opt.Stderr = io.Discard
	}
	queries := opt.Queries
	if queries == nil {
		queries = PackFor(opt.Platform)
	}
	if len(queries) == 0 {
		return nil, fmt.Errorf("no query pack for platform %q", opt.Platform)
	}
	for _, name := range opt.Looks {
		l, ok := LookFor(name, opt.Platform)
		if !ok {
			return nil, fmt.Errorf("there is no closer look %q for %s; the looks are: %s", name, opt.Platform, strings.Join(LookNames(), ", "))
		}
		queries = append(append([]Query{}, queries...), l.Query)
	}

	bin, prefix, err := resolveOsquery(opt.OsqueryPath, opt.Platform)
	if err != nil {
		return nil, err
	}
	var warnings []string
	if problem := unsafeBinary(bin, opt.Platform); problem != "" {
		if !opt.AllowUnsafe {
			return nil, fmt.Errorf("refusing to run %s: %s (move it to a location only administrators can write, or pass -allow-unsafe-osquery for testing)", bin, problem)
		}
		warnings = append(warnings, "unsafe-osquery-location: "+problem)
	}
	// Without administrator rights osquery returns partial data (no process
	// names behind ports, no BitLocker state, unreadable key folders), and a
	// partial inventory can look clean. Record it so the assessment says so.
	if !isElevated() {
		warnings = append(warnings, "not-elevated: the collector ran without administrator/root rights, so parts of this inventory are missing")
		fmt.Fprintln(opt.Stderr, "warning: not running as administrator/root; this inventory will be incomplete")
	}
	sum, err := fileSHA256(bin)
	if err != nil {
		return nil, err
	}

	tmp, err := workDir(opt.Platform, isElevated(), "osq")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "osquery.conf"), []byte("{}\n"), 0o600); err != nil {
		return nil, err
	}
	env := cleanEnv(opt.Platform, tmp)

	ver, err := osqueryVersion(ctx, bin, prefix, env)
	if err != nil {
		return nil, err
	}
	if compareDotted(ver, opt.MinOsquery) < 0 {
		return nil, fmt.Errorf("osquery %s is older than the minimum %s; update it first", ver, opt.MinOsquery)
	}

	flags := HardenedFlags(opt.Platform, tmp, tablesOf(queries))
	host := opt.Host
	if host == "" {
		host = hostname.Own()
	}
	who := ""
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	s := &snapshot.Snapshot{
		Schema:      snapshot.Schema,
		Host:        host,
		CollectedAt: time.Now().UTC().Truncate(time.Second),
		Platform:    opt.Platform,
		Collector:   snapshot.Collector{Version: opt.Version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, User: who},
		Osquery:     snapshot.Osquery{Path: bin, Version: ver, SHA256: sum, Flags: flags},
		Tables:      map[string]snapshot.Table{},
		Warnings:    warnings,
	}
	// The decoys a person planted on this host, if any (whitehat decoy). The
	// list decides which decoy events are kept; it never changes a query.
	list := opt.DecoyList
	if list == "" {
		list = decoy.ListPath()
	}
	decoys, _ := decoy.Load(list) // a list that cannot be read is reported below
	// A list a program running as the person may have changed is still
	// checked, and the assessment asks the person to look it over.
	if why := decoy.Untrusted(list); why != "" {
		s.Warnings = append(s.Warnings, "decoy-list-untrusted: "+why)
	}
	for _, q := range queries {
		fmt.Fprintf(opt.Stderr, "  %-20s ", q.Name)
		var t snapshot.Table
		switch {
		case q.Post == "":
			t = runQuery(ctx, bin, prefix, flags, env, q, opt.Timeout)
		case !decoyAsked(q.Post, decoys):
			t = decoyNotAsked(q)
		default:
			t = keepDecoyEvents(runQuery(ctx, bin, prefix, flags, env, q, opt.Timeout), q.Post, decoys)
		}
		if t.Error != "" {
			fmt.Fprintf(opt.Stderr, "error: %s\n", firstLine(t.Error))
		} else {
			fmt.Fprintf(opt.Stderr, "%d rows\n", len(t.Rows))
		}
		s.Tables[q.Name] = t
	}
	// Of a decoy file only its existence, size and change time are looked at.
	if rows, err := decoy.Check(list); rows != nil || err != nil {
		t := snapshot.Table{Source: "decoy-check", Query: "existence, size and change time of the files listed in " + decoy.ListName + ", and the decoy account it records", Rows: rows}
		if err != nil {
			t.Error = err.Error()
		}
		fmt.Fprintf(opt.Stderr, "  %-20s %d files\n", "decoys", len(rows))
		s.Tables["decoys"] = t
	}
	// How the listening and auto-starting programs were built, read from their
	// files (built.go). No program is run.
	if builtHere(opt) && !opt.NoBuilt {
		programs, modules := builtTables(ctx, s)
		fmt.Fprintf(opt.Stderr, "  %-20s %d programs, %d modules\n", "built", len(programs.Rows), len(modules.Rows))
		s.Tables["built"], s.Tables["built_modules"] = programs, modules
	}
	// A few settings that only a text file holds, read from four fixed places
	// (configfiles.go). Only the values of the keywords named there are kept.
	if configHere(opt) {
		tables := configTables(&configReader{})
		fmt.Fprintf(opt.Stderr, "  %-20s %s\n", "config files", configNote(tables))
		for name, t := range tables {
			s.Tables[name] = t
		}
		// Whether the volume the system is on is an LVM logical volume: one
		// line of the kernel's, of which one word is kept.
		if _, ok := s.Tables["root_mount"]; ok {
			t := rootVolumeTable(&configReader{}, rootDevices(s))
			fmt.Fprintf(opt.Stderr, "  %-20s %d rows\n", "root volume", len(t.Rows))
			s.Tables["root_volume"] = t
		}
	}
	if opt.Platform == linux && opt.AptSimulation {
		if _, err := os.Stat("/usr/bin/apt-get"); err == nil {
			fmt.Fprintf(opt.Stderr, "  %-20s ", "apt_pending")
			t := aptSimulation(ctx, env, opt.Timeout)
			if t.Error != "" {
				fmt.Fprintf(opt.Stderr, "error: %s\n", firstLine(t.Error))
			} else {
				fmt.Fprintf(opt.Stderr, "%d pending\n", len(t.Rows))
			}
			s.Tables["apt_pending"] = t
		}
	}
	return s, nil
}

// HardenedFlags are the osquery shell flags for every query. The config,
// database, pidfile and logger paths all point into a private temporary
// directory, so the host's own /etc/osquery or ProgramData\osquery settings
// cannot add queries, and nothing is left behind.
func HardenedFlags(platform, tmp string, tables []string) []string {
	f := []string{
		"--disable_extensions",
		"--disable_database",
		"--disable_events",
		"--disable_distributed",
		"--disable_carver",
		"--enable_tables=" + strings.Join(tables, ","),
		"--config_plugin=filesystem",
		"--config_path=" + filepath.Join(tmp, "osquery.conf"),
		"--database_path=" + filepath.Join(tmp, "db"),
		"--pidfile=" + filepath.Join(tmp, "pid"),
		"--logger_path=" + tmp,
	}
	if platform != windows {
		f = append(f, "--extensions_socket="+filepath.Join(tmp, "em"))
	}
	return f
}

func runQuery(ctx context.Context, bin string, prefix, flags, env []string, q Query, timeout time.Duration) snapshot.Table {
	sum := sha256.Sum256([]byte(q.SQL))
	t := snapshot.Table{Source: "osquery", Query: q.SQL, QuerySHA: hex.EncodeToString(sum[:])}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append(append(append([]string{}, prefix...), flags...), "--json", q.SQL)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second // do not hang if a child keeps the output pipe open
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	start := time.Now()
	err := cmd.Run()
	t.Millis = time.Since(start).Milliseconds()
	if ctx.Err() == context.DeadlineExceeded {
		t.Error = fmt.Sprintf("timed out after %s", timeout)
		return t
	}
	rows, perr := parseRows(out.Bytes())
	if err != nil || perr != nil {
		msg := strings.TrimSpace(errorLines(errb.String()))
		if msg == "" && perr != nil {
			msg = perr.Error()
		}
		if msg == "" {
			msg = err.Error()
		}
		t.Error = msg
		return t
	}
	if q.Name == "startup_items" && len(rows) == 0 {
		// macOS refuses the list of background items to a program without
		// Full Disk Access. osquery then ends well with no rows, and says so
		// only in its log: without this the list would read as empty.
		if why := refusedLine(errb.String()); why != "" {
			t.Error = why
			return t
		}
	}
	for col, how := range q.Redact {
		for _, r := range rows {
			v, ok := r[col]
			if !ok {
				continue
			}
			switch how {
			case "ssh-fingerprint":
				r[col] = sshFingerprint(v)
			case "program-only":
				r[col] = ProgramOnly(v)
			case "script-only":
				r[col] = ScriptOnly(v)
			case "launch-program":
				r[col] = LaunchProgram(v)
			default:
				delete(r, col)
			}
		}
		t.Redacted = append(t.Redacted, col+":"+how)
	}
	t.Rows = rows
	return t
}

// interpreters run a script: what such a launch item starts is the script.
var interpreters = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "csh": true, "tcsh": true, "env": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "osascript": true, "node": true, "php": true, "open": true}

// LaunchProgram is what a Mac's launch item starts, from the item's Program
// and, after a tab, its ProgramArguments as osquery gives them (joined by
// spaces). The program is Program, or the first argument. Where that is a
// shell or another interpreter, the first file it is handed is what runs, and
// that path is kept in its place. Every other argument is dropped: a command
// line can hold a password.
func LaunchProgram(v string) string {
	prog, args, _ := strings.Cut(v, "\t")
	prog = strings.TrimSpace(prog)
	words := strings.Fields(args)
	if len(words) > 0 {
		if prog == "" {
			prog = words[0]
		}
		words = words[1:] // the program's own name
	}
	base := prog[strings.LastIndexByte(prog, '/')+1:]
	if interpreters[base] || interpreters[strings.TrimRight(base, "0123456789.")] {
		for _, w := range words {
			if strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~/") {
				return w
			}
		}
	}
	return prog
}

var programExt = regexp.MustCompile(`(?i)^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|js|wsf|dll|msi|scr|sh|py|pl))(?:["\s]|$)`)

var windowsPath = regexp.MustCompile(`^(?:[A-Za-z]:\\|%[A-Za-z0-9_()]+%|\\\\)`)

// secondPath finds a second Windows path after a space: an argument.
var secondPath = regexp.MustCompile(`\s(?:[A-Za-z]:\\|%[A-Za-z0-9_()]+%|\\\\)`)

// ProgramOnly cuts a command line down to the program it starts and drops the
// arguments, which can hold passwords and tokens. A quoted program keeps what
// is inside the quotes; otherwise the text up to the first known program
// extension is kept (so a path with spaces survives), or failing that the
// first word.
func ProgramOnly(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if end := strings.Index(cmd[1:], `"`); end >= 0 {
			return cmd[1 : 1+end]
		}
		cmd = strings.TrimPrefix(cmd, `"`) // no closing quote: judge the rest as unquoted
	}
	// Only a Windows path (drive letter, %VARIABLE% or \\server) may contain
	// spaces without quotes. Anything that looks like the start of an argument
	// inside the kept part means the guess was wrong; fall back to one word.
	if windowsPath.MatchString(cmd) {
		if m := programExt.FindStringSubmatch(cmd); m != nil && !strings.Contains(m[1], " -") && !strings.Contains(m[1], " /") && !strings.ContainsAny(m[1], `"'`) && !secondPath.MatchString(m[1]) {
			return m[1]
		}
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return cmd[:i]
	}
	return cmd
}

func parseRows(b []byte) ([]map[string]string, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errors.New("no output")
	}
	var raw []map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("output is not a JSON array: %w", err)
	}
	rows := make([]map[string]string, 0, len(raw))
	for _, r := range raw {
		m := make(map[string]string, len(r))
		for k, v := range r {
			switch x := v.(type) {
			case string:
				m[k] = x
			case nil:
				m[k] = ""
			default:
				m[k] = fmt.Sprint(x)
			}
		}
		rows = append(rows, m)
	}
	return rows, nil
}

// errorLines keeps osquery's error lines and drops its routine warnings.
// refusedLine is the first line of osquery's log that says the system kept
// it from reading something, without the time and place the log puts first,
// or "".
func refusedLine(log string) string {
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, "not permitted") && !strings.Contains(l, "Permission denied") {
			continue
		}
		l = strings.TrimSpace(l)
		// "E1228 10:15:00.123456 12345 file.cpp:42] the words"
		if i := strings.Index(l, "] "); i >= 0 && i < 60 {
			l = l[i+2:]
		}
		if len(l) > 300 {
			l = l[:300]
		}
		return l
	}
	return ""
}

func errorLines(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "W") && len(l) > 5 && l[1] >= '0' && l[1] <= '9' {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

// sshFingerprint turns a base64 public key into the OpenSSH SHA256 fingerprint.
func sshFingerprint(key string) string {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return "unparseable-key"
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// aptLineRe matches simulated install lines, for example:
// Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
var aptLineRe = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*) \[([^\]]+)\]\)`)

// AptCommand is the only command, besides osquery, that the collector runs.
// -s simulates: apt-get prints what an upgrade would do and changes nothing.
// The two empty Dir::Cache options keep apt's package cache in memory, so the
// simulation does not rewrite /var/cache/apt/*.bin either.
var AptCommand = []string{"/usr/bin/apt-get", "-s",
	"-o", "Debug::NoLocking=true",
	"-o", "Dir::Cache::pkgcache=",
	"-o", "Dir::Cache::srcpkgcache=",
	"dist-upgrade"}

func aptSimulation(ctx context.Context, env []string, timeout time.Duration) snapshot.Table {
	q := strings.Join(AptCommand, " ")
	sum := sha256.Sum256([]byte(q))
	t := snapshot.Table{Source: "apt-simulation", Query: q, QuerySHA: hex.EncodeToString(sum[:])}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, AptCommand[0], AptCommand[1:]...)
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	start := time.Now()
	err := cmd.Run()
	t.Millis = time.Since(start).Milliseconds()
	if err != nil {
		t.Error = strings.TrimSpace(errb.String())
		if t.Error == "" {
			t.Error = err.Error()
		}
		return t
	}
	t.Rows = ParseAptSimulation(out.String())
	return t
}

// ParseAptSimulation extracts pending upgrades from apt-get -s output.
func ParseAptSimulation(out string) []map[string]string {
	rows := []map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		m := aptLineRe.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		origin := strings.TrimSpace(m[4])
		lo := strings.ToLower(origin)
		security := strings.Contains(lo, "-security") || strings.Contains(lo, "/security")
		rows = append(rows, map[string]string{
			"package":   m[1],
			"current":   m[2],
			"candidate": m[3],
			"origin":    origin,
			"arch":      m[5],
			"security":  strconv.FormatBool(security),
		})
	}
	return rows
}

func osqueryVersion(ctx context.Context, bin string, prefix, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append(append([]string{}, prefix...), "--version")...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s --version failed: %v: %s", bin, err, firstLine(string(out)))
	}
	m := versionRe.FindStringSubmatch(string(out))
	if m == nil {
		return "", fmt.Errorf("could not read osquery version from %q", firstLine(string(out)))
	}
	return m[1], nil
}

// resolveOsquery finds the osquery binary. osqueryd runs as a shell with -S.
func resolveOsquery(path, platform string) (string, []string, error) {
	var candidates []string
	if path != "" {
		candidates = []string{path}
	} else {
		exe, _ := os.Executable()
		dir := filepath.Dir(exe)
		if platform == windows {
			candidates = []string{
				filepath.Join(dir, "osqueryi.exe"),
				filepath.Join(dir, "osquery", "osqueryi.exe"),
			}
			// Program Files as Windows says it (see winps), never as the
			// environment does.
			if pf := winps.ProgramFiles(); pf != "" {
				candidates = append(candidates,
					filepath.Join(pf, "osquery", "osqueryi.exe"),
					// Where the setup program puts it; found also when whitehat
					// itself runs from an unpacked zip elsewhere.
					filepath.Join(pf, "whitehat", "osqueryi.exe"))
			}
		} else {
			candidates = []string{
				filepath.Join(dir, "osqueryi"),
				filepath.Join(dir, "osqueryd"),
				filepath.Join(dir, "osquery", "osqueryd"),
				"/opt/osquery/bin/osqueryd",
				"/usr/bin/osqueryi",
				"/usr/local/bin/osqueryi",
				"/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd",
			}
		}
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		st, err := os.Stat(real)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		var prefix []string
		if strings.HasPrefix(strings.ToLower(filepath.Base(real)), "osqueryd") {
			prefix = []string{"-S"}
		}
		return real, prefix, nil
	}
	if path != "" {
		return "", nil, fmt.Errorf("osquery not found at %s", path)
	}
	return "", nil, fmt.Errorf("osquery not found; pass -osquery <path to osqueryi or osqueryd>")
}

// Elevated reports whether this process has administrator or root rights.
func Elevated() bool { return isElevated() }

// Probe finds the osquery the collector would use on this machine and asks it
// for its version. It runs nothing else. Besides the collector's own search
// path it looks in the folders the install scripts use, so it also works from
// a development build.
func Probe(ctx context.Context) (path, version string, err error) {
	bin, prefix, err := resolveOsquery("", runtime.GOOS)
	if err != nil {
		var extra []string
		if runtime.GOOS == windows {
			for _, d := range winps.ProgramFolders() {
				extra = append(extra, filepath.Join(d, "whitehat", "osqueryi.exe"))
			}
		} else {
			extra = []string{"/opt/whitehat/osqueryd", "/opt/whitehat/osqueryi"}
		}
		for _, c := range extra {
			if bin, prefix, err = resolveOsquery(c, runtime.GOOS); err == nil {
				break
			}
		}
		if err != nil {
			return "", "", fmt.Errorf("osquery was not found on this computer")
		}
	}
	version, err = osqueryVersion(ctx, bin, prefix, cleanEnv(runtime.GOOS, os.TempDir()))
	return bin, version, err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// cleanEnv gives osquery a minimal environment, so variables from the calling
// shell (LD_PRELOAD, a hostile PATH, proxy settings) do not reach it.
func cleanEnv(platform, tmp string) []string {
	if platform == windows {
		root := winps.Root() // as Windows names it, never as the environment does
		return []string{
			"SystemRoot=" + root,
			"windir=" + root,
			"PATH=" + root + `\System32;` + root,
			"PATHEXT=.COM;.EXE;.BAT;.CMD",
			"ComSpec=" + root + `\System32\cmd.exe`,
			"ProgramData=" + winps.ProgramData(),
			"TEMP=" + tmp,
			"TMP=" + tmp,
			"USERPROFILE=" + tmp,
			"LOCALAPPDATA=" + tmp,
			"APPDATA=" + tmp,
		}
	}
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + tmp,
		"TMPDIR=" + tmp,
		"LANG=C",
		"LC_ALL=C",
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = wording.Cut(s, 160)
	}
	return s
}

// compareDotted compares versions like 5.23.1.
func compareDotted(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// BinaryProblem says why a program file could be replaced by a
// non-administrator, or returns "" when its location is safe. The scanner
// applies the same rule to nmap that the collector applies to osquery.
func BinaryProblem(path string) string { return unsafeBinary(path, runtime.GOOS) }

// FileSHA256 hashes a file.
func FileSHA256(path string) (string, error) { return fileSHA256(path) }

// CompareDotted is exported for the assessor.
func CompareDotted(a, b string) int { return compareDotted(a, b) }

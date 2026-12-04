package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A Look is one closer look: a fixed, reviewed question that is not part of
// every collection, because it is only worth asking when something else
// raised it. The agent's round may ask a host for one (internal/agent,
// looks.go); the host's own collector answers at its next collection. Like the
// pack, the list is compiled in: a request names a look, it cannot word one.
type Look struct {
	Name  string `json:"name"`
	About string `json:"about"` // what it reads, in words for the owner
	Query Query  `json:"query"`
}

// The programs that sign in to other computers, and the ones that run scripts.
const lookPrograms = "'ssh.exe','scp.exe','sftp.exe','plink.exe','pscp.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','cmd.exe','python.exe','pythonw.exe'," +
	"'ssh','scp','sftp','rsync','bash','sh','zsh','python','python3'"

// Looks is every closer look.
var Looks = []Look{
	{Name: "scripts", About: "which scripts and SSH programs are running there now, and what started each",
		Query: Query{Name: "look_scripts", Platforms: all, Tables: []string{"processes"},
			SQL: "SELECT p.name, p.path, p.cmdline AS script, p.cwd, p.start_time, pp.name AS parent, pp.cmdline AS parent_script FROM processes p LEFT JOIN processes pp ON pp.pid = p.parent " +
				"WHERE lower(p.name) IN (" + lookPrograms + ") LIMIT 200;",
			Redact: map[string]string{"script": "script-only", "parent_script": "script-only"},
			Why:    "the SSH programs and script runners running at this moment, the script each one runs and the program that started it; of a command line only the script's path is kept, every other argument is dropped"}},
	{Name: "power", About: "how often that computer went to sleep and woke in the last 7 days",
		Query: Query{Name: "look_power", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
			SQL: "SELECT eventid, provider_name, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = 'System' AND eventid IN (1,42,107,506,507) AND timestamp = '" + days7 + "' AND provider_name IN ('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Power-Troubleshooter') GROUP BY eventid, provider_name;",
			Why: "how often Windows recorded going to sleep (42, 506) and waking (1, 107, 507) in the last 7 days; counts and dates only"}},
}

// LookFor returns the named look when it exists for the platform.
func LookFor(name, platform string) (Look, bool) {
	for _, l := range Looks {
		if l.Name != name {
			continue
		}
		for _, p := range l.Query.Platforms {
			if p == platform {
				return l, true
			}
		}
	}
	return Look{}, false
}

// LookNames lists the looks, for messages.
func LookNames() []string {
	var out []string
	for _, l := range Looks {
		out = append(out, l.Name)
	}
	sort.Strings(out)
	return out
}

// AskedFile is where the agent's round writes what it asks for, inside the
// environment folder.
const AskedFile = "looks.json"

// AskedFor is how long a request stands.
const AskedFor = 7 * 24 * time.Hour

// Asked reads the requests in an environment folder and returns the names of
// the looks asked of this host that still stand. The file is input like any
// other: a name that is not in the compiled-in list is ignored, and nothing
// else in the file is used.
func Asked(env, host, platform string, now time.Time) []string {
	p := filepath.Join(env, "agent", AskedFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var reqs []struct {
		Host     string    `json:"host"`
		Look     string    `json:"look"`
		Asked    time.Time `json:"asked"`
		Answered time.Time `json:"answered"`
	}
	if json.Unmarshal(b, &reqs) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range reqs {
		if r.Host != host || seen[r.Look] || !r.Answered.IsZero() || now.Sub(r.Asked) > AskedFor || r.Asked.After(now.Add(time.Hour)) {
			continue
		}
		if _, ok := LookFor(r.Look, platform); ok {
			seen[r.Look] = true
			out = append(out, r.Look)
		}
	}
	sort.Strings(out)
	return out
}

var scriptRe = regexp.MustCompile(`(?i)(?:"([^"]+\.(?:ps1|vbs|js|wsf|py|bat|cmd|sh|pl))"|(?:^|\s)([^\s"]+\.(?:ps1|vbs|js|wsf|py|bat|cmd|sh|pl))(?:\s|$))`)

// ScriptOnly keeps, of a command line, the path of the first script it names
// and drops everything else: the other arguments can hold passwords and
// tokens. A command line that names no script becomes empty.
func ScriptOnly(cmd string) string {
	m := scriptRe.FindStringSubmatch(cmd)
	if m == nil {
		return ""
	}
	if m[1] != "" {
		return strings.TrimSpace(m[1])
	}
	return m[2]
}

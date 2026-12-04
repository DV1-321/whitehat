package assess

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// builtPrograms reads what the collector found in the program files
// themselves (internal/built): which build-time protections each has, and
// which Electron apps will run somebody else's script as themselves.
//
// It states what a file was built with. It does not look for a weakness in
// any program, and a missing protection is not one: it is what makes a
// weakness, if the program has one, much easier to use. So only a program
// that other computers can reach becomes a finding.
func (r *run) builtPrograms(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("built") {
		return
	}
	// The programs other computers can reach.
	reach := map[string]bool{}
	for _, row := range s.Rows("listening_ports") {
		if p := row["process_path"]; p != "" && addrScope(row["address"]) != "loopback" {
			reach[p] = true
		}
	}
	base := func(p string) string {
		return filepath.Base(strings.ReplaceAll(p, `\`, "/"))
	}
	var weak, lines, substance, runAsNode []string
	read, unread, goBuilt := 0, 0, 0
	facts := map[string]string{}
	for _, row := range s.Rows("built") {
		p := row["path"]
		if row["format"] == "" {
			unread++
			continue
		}
		read++
		if row["go"] != "" {
			goBuilt++
		}
		if row["electron"] == "yes" && row["fuse_RunAsNode"] == "on" {
			runAsNode = append(runAsNode, base(p))
		}
		var missing []string
		if row["aslr"] == "no" || row["pie"] == "no" {
			missing = append(missing, "it is loaded at the same address every time")
		}
		if row["dep"] == "no" || row["nx"] == "no" {
			missing = append(missing, "its data can be run as code")
		}
		if len(missing) == 0 || !reach[p] {
			continue
		}
		weak = append(weak, base(p))
		lines = append(lines, fmt.Sprintf("%s: %s", p, strings.Join(missing, ", and ")))
		substance = append(substance, p)
		facts["program_"+base(p)] = strings.Join(missing, "; ")
	}
	sort.Strings(weak)
	sort.Strings(lines)
	sort.Strings(substance)
	runAsNode = uniq(sortedCopy(runAsNode))

	note := fmt.Sprintf("%s read (the ones that listen on a port or start with the computer), %d built with Go", plural(read, "program file", "program files"), goBuilt)
	if unread > 0 {
		note += fmt.Sprintf(", %d could not be read", unread)
	}
	if len(runAsNode) > 0 {
		note += fmt.Sprintf(". %s will run a script handed to %s as the app itself (%s): any program already running as you can use that, so it matters only once something else got in",
			plural(len(runAsNode), "Electron app", "Electron apps"), map[bool]string{true: "it", false: "them"}[len(runAsNode) == 1], listLimit(runAsNode, 6))
	}
	if len(weak) == 0 {
		r.check(h.Name, "program build protections", "pass", note+". Every program other computers can reach has address randomisation and non-executable data.")
		return
	}
	r.check(h.Name, "program build protections", "fail", note+fmt.Sprintf(". %s other computers can reach lack a basic protection: %s.", plural(len(weak), "program", "programs"), listLimit(weak, 6)))
	r.add(Finding{
		Key: "built/" + h.Name + "/unprotected", Host: h.Name, Category: "exposure", Severity: "low",
		Title: fmt.Sprintf("%s on %s that other computers can reach %s built without a basic protection", plural(len(weak), "program", "programs"), h.Name, map[bool]string{true: "was", false: "were"}[len(weak) == 1]),
		Detail: "Read from the program files themselves, without running them: " + strings.Join(lines, "; ") + ". " +
			"This is not a weakness by itself. It means that a memory error in the program, if it has one, is far easier to turn into control of it, and this program answers other computers.",
		Recommendation: "Update the program: current builds of nearly everything have both protections. If there is no newer build, limit which addresses may reach its port in the firewall, or stop it if you can do without it. " +
			"On Windows, Exploit protection (Windows Security, App & browser control) can force both for one program; try that with the program's maker's advice, because some old programs stop working.",
		Evidence:  []string{r.snapEv(s, "built"), r.snapEv(s, "listening_ports")},
		Facts:     facts,
		Substance: substance,
	})
}

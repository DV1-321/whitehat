package assess

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// builtModules matches the Go modules compiled into the programs the
// collector read, and the Go standard library of each, against the published
// advisories for Go (OSV). Matching happens here, on this machine; the list of
// modules is never sent anywhere.
//
// A match says the program contains a version of a library that has a
// published weakness. It does not say the program uses the weak part of it:
// that cannot be told from a module list, and the finding says so.
func (r *run) builtModules(h charter.Host, s *snapshot.Snapshot) {
	const name = "libraries inside programs"
	if !s.Has("built_modules") || !s.Has("built") {
		return
	}
	type lib struct{ module, version string }
	inside := map[lib][]string{} // library -> the programs it is inside
	names := map[string]bool{}
	add := func(l lib, program string) {
		if l.module == "" || l.version == "" || program == "" {
			return
		}
		inside[l] = append(inside[l], program)
		names[l.module] = true
	}
	for _, row := range s.Rows("built_modules") {
		add(lib{row["module"], row["version"]}, row["path"])
	}
	for _, row := range s.Rows("built") {
		add(lib{"stdlib", goToolchainVersion(row["go"])}, row["path"])
	}
	if len(inside) == 0 {
		return
	}
	if _, ok := r.in.Feeds.OSVZips["Go"]; !ok {
		r.check(h.Name, name, "skip", "the advisories for Go are not downloaded")
		r.cover(fmt.Sprintf("The %d libraries found inside programs on %s were not checked against advisories: run `whitehat feeds update`.", len(inside), h.Name))
		return
	}
	recs, err := r.in.Feeds.OSVRecords(r.ctx, "Go", func(e, n string) bool { return e == "Go" && names[n] })
	if err != nil {
		r.check(h.Name, name, "skip", err.Error())
		return
	}
	reach := map[string]bool{}
	for _, row := range s.Rows("listening_ports") {
		if p := row["process_path"]; p != "" && addrScope(row["address"]) != "loopback" {
			reach[p] = true
		}
	}
	base := func(p string) string { return filepath.Base(strings.ReplaceAll(p, `\`, "/")) }

	type hit struct {
		lib
		fixed    string
		ids      []string
		programs []string
	}
	hits := map[lib]*hit{}
	var cves, kev, ev []string
	ev = append(ev, r.snapEv(s, "built_modules"), r.snapEv(s, "built"))
	for _, rec := range recs {
		for l, programs := range inside {
			affected, fixed, _ := rec.Match("Go", l.module, l.version, semverCompare)
			if !affected {
				continue
			}
			x := hits[l]
			if x == nil {
				x = &hit{lib: l, programs: uniq(sortedCopy(programs))}
				hits[l] = x
			}
			x.ids = append(x.ids, rec.ID)
			if fixed != "" && (x.fixed == "" || semverCompare(fixed, x.fixed) > 0) {
				x.fixed = fixed
			}
			for _, c := range rec.CVEs() {
				cves = append(cves, c)
				if id, ok := r.kevEv(c); ok {
					kev = append(kev, c)
					ev = append(ev, id)
				}
			}
			if len(ev) < 60 {
				ev = append(ev, r.feedEv("osv/Go", "osv:"+rec.ID, fmt.Sprintf("Go advisory %s covering %s: %s", rec.ID, l.module, firstN(rec.Summary, 160))))
			}
		}
	}
	checked := fmt.Sprintf("%d libraries inside %s checked against the advisories for Go", len(inside), plural(len(s.Rows("built")), "program", "programs"))
	if len(hits) == 0 {
		r.check(h.Name, name, "pass", checked+": none has a published weakness.")
		return
	}
	list := make([]*hit, 0, len(hits))
	for _, x := range hits {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].module != list[j].module {
			return list[i].module < list[j].module
		}
		return list[i].version < list[j].version
	})
	programs := map[string]bool{}
	reachable := false
	var lines, substance []string
	facts := map[string]string{}
	for _, x := range list {
		var in []string
		for _, p := range x.programs {
			programs[p] = true
			reachable = reachable || reach[p]
			in = append(in, base(p))
		}
		what := x.module
		if what == "stdlib" {
			what = "the Go standard library"
		}
		fix := "no fixed version is published"
		if x.fixed != "" {
			fix = "fixed in " + x.fixed
		}
		lines = append(lines, fmt.Sprintf("%s %s inside %s (%s; %s)", what, x.version, listLimit(uniq(in), 4), listLimit(uniq(sortedCopy(x.ids)), 3), fix))
		// One line for each library in each program: an answer then still
		// covers the finding when a program drops out (it was updated), and
		// not when the library turns up in one more program.
		for _, p := range uniq(in) {
			substance = append(substance, x.module+" inside "+p)
		}
		facts["lib_"+x.module] = x.version + " -> " + x.fixed
	}
	more := ""
	if len(lines) > 12 {
		more = fmt.Sprintf("; and %d more", len(lines)-12)
		lines = lines[:12]
	}
	sev := "low"
	if reachable {
		sev = "medium"
	}
	if len(kev) > 0 {
		sev = "high"
	}
	var progNames []string
	for p := range programs {
		progNames = append(progNames, base(p))
	}
	progNames = uniq(sortedCopy(progNames))
	r.check(h.Name, name, "fail", fmt.Sprintf("%s: %d have a published weakness, inside %s.", checked, len(hits), listLimit(progNames, 6)))
	detail := "Read from the program files, without running them: " + strings.Join(lines, "; ") + more + ". " +
		"This says the program contains that version of the library. It does not say the program uses the weak part of it; a module list cannot tell."
	if len(kev) > 0 {
		detail += " CISA lists " + strings.Join(uniq(sortedCopy(kev)), ", ") + " as used in attacks."
	}
	if reachable {
		detail += " At least one of these programs answers other computers."
	}
	r.add(Finding{
		Key: "built/" + h.Name + "/modules", Host: h.Name, Category: "package-vulns", Severity: sev,
		Title:  fmt.Sprintf("%s on %s %s libraries inside with published weaknesses", plural(len(progNames), "program", "programs"), h.Name, map[bool]string{true: "has", false: "have"}[len(progNames) == 1]),
		Detail: detail,
		Recommendation: "Update the program itself (" + listLimit(progNames, 6) + "): a library inside a program is replaced only by a new build from its maker. " +
			"If the newest build still has it, limit which addresses may reach the program, and check again after its next release.",
		Evidence:  ev,
		CVEs:      cves,
		KEV:       kev,
		Facts:     facts,
		Substance: sortedUniq(substance),
	})
}

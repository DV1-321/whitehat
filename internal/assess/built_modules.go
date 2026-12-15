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
	own := map[string]bool{} // programs that are whitehat itself, which winget does not install
	for _, row := range s.Rows("built") {
		add(lib{"stdlib", goToolchainVersion(row["go"])}, row["path"])
		if row["go_main"] == "whitehat" {
			own[row["path"]] = true
		}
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
	// In a fixed order: the evidence of a finding is compared with the one an
	// answer was given for, and must not differ from run to run by chance.
	libs := make([]lib, 0, len(inside))
	for l := range inside {
		libs = append(libs, l)
	}
	sort.Slice(libs, func(i, j int) bool {
		if libs[i].module != libs[j].module {
			return libs[i].module < libs[j].module
		}
		return libs[i].version < libs[j].version
	})
	for _, rec := range recs {
		for _, l := range libs {
			programs := inside[l]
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
	var progNames, others, ours, reached, otherPaths []string
	for p := range programs {
		progNames = append(progNames, base(p))
		if reach[p] {
			reached = append(reached, base(p))
		}
		if own[p] {
			ours = append(ours, base(p))
		} else {
			others = append(others, base(p))
			otherPaths = append(otherPaths, p)
		}
	}
	progNames, others, ours = uniq(sortedCopy(progNames)), uniq(sortedCopy(others)), uniq(sortedCopy(ours))
	r.check(h.Name, name, "fail", fmt.Sprintf("%s: %d have a published weakness, inside %s.", checked, len(hits), listLimit(progNames, 6)))
	detail := "Read from the program files, without running them: " + strings.Join(lines, "; ") + more + ". " +
		"This says the program contains that version of the library. It does not say the program uses the weak part of it; a module list cannot tell."
	if len(kev) > 0 {
		detail += " CISA lists " + strings.Join(uniq(sortedCopy(kev)), ", ") + " as used in attacks."
	}
	if reachable {
		detail += " At least one of these programs answers other computers."
	}
	key := "built/" + h.Name + "/modules"
	// The limit on addresses is advice only where a program answers other
	// computers; a program that answers this computer alone has nothing to
	// limit.
	meanwhile := "check again after its next release."
	if reachable {
		reached = uniq(sortedCopy(reached))
		meanwhile = "limit which addresses may reach " + map[bool]string{true: "the program that answers", false: "the programs that answer"}[len(reached) == 1] + " other computers (" + listLimit(reached, 4) + "), and check again after its next release."
	}
	rec := ""
	if len(others) > 0 {
		rec = "Update the program itself (" + listLimit(others, 6) + "): a library inside a program is replaced only by a new build from its maker. " +
			"If the newest build still has it, " + meanwhile
	}
	// whitehat's own fix (internal/remediate, program-updates), the one the
	// finding of installed programs carries: winget installs each maker's
	// newest build of the programs it knows. It is partial by nature: a
	// program winget does not know, or whose newest build still has the
	// library, stays, so only the next reading of the host clears the
	// finding, and "Fix this" does that reading right after. A finding of
	// whitehat's own program alone carries no fix: winget does not install it.
	// The daily run alone acts only on the computer it runs on, so the advice
	// to tick it names the host. A program that another of whitehat's
	// updaters covers, by where it is installed, gets that updater as well.
	var fixes []Fix
	if s.Platform == "windows" && len(others) > 0 {
		fixes = []Fix{{"control", "program-updates"}}
		ids, via := updatersFor(otherPaths)
		for _, id := range ids {
			fixes = append(fixes, Fix{"control", id})
		}
		also := ","
		if len(via) > 0 {
			also = ", " + strings.Join(via, ", ") + ","
		}
		rec = "Update the programs these libraries are inside (" + listLimit(others, 6) + "): a library inside a program is replaced only by a new build from its maker. " +
			"whitehat can do it for you: \"Fix this\" on the page, or `whitehat fix -key " + key + "`. " +
			"It has winget, the package manager that comes with Windows, update every program it has a newer version of" + also + " then reads " + h.Name + " again; a program whose new build no longer has a weak library leaves this finding. " +
			"A program that is open may be left; close it and fix again. Started from another computer over SSH, the fix leaves OpenSSH and Tailscale, which that connection runs on; they are updated when whitehat runs on " + h.Name + " itself. " +
			"To have whitehat keep programs up to date every day by itself, tick the updaters under Settings of whitehat on " + h.Name + " (there, the same for all of them at once: `whitehat alone -allow updates`). " +
			"A program none of these has a newer version of may have one from its maker's site. " +
			"If even the maker's newest build still has the library (a fix published days ago is often in no build yet), " + meanwhile
		if by := scoopBy(otherPaths); len(by) > 0 {
			rec += " " + listLimit(by, 4) + map[bool]string{true: " was", false: " were"}[len(by) == 1] + " installed by scoop, which whitehat runs only as you, never with administrator rights, because any program running as you can change it. Tick scoop under Updates in Settings of whitehat on " + h.Name + " (`whitehat alone -allow scoop-updates`): the task \"whitehat updates as you\" then updates it every day. Or in your own PowerShell window, not elevated, run `scoop update` and then `scoop update *`."
		}
	}
	if len(ours) > 0 {
		is := map[bool]string{true: "is", false: "are"}[len(ours) == 1]
		self := listLimit(ours, 3) + " " + is + " whitehat itself"
		if s.Platform == "windows" {
			self += ", which winget does not install"
		}
		if rec == "" {
			rec = "Install whitehat's newest release: " + self + ", and a library inside it is replaced only by a new build."
		} else {
			rec += " " + self + ": install whitehat's newest release."
		}
	}
	r.add(Finding{
		Key: key, Host: h.Name, Category: "package-vulns", Severity: sev,
		Title:          fmt.Sprintf("%s on %s %s libraries inside with published weaknesses", plural(len(progNames), "program", "programs"), h.Name, map[bool]string{true: "has", false: "have"}[len(progNames) == 1]),
		Detail:         detail,
		Recommendation: rec,
		Fixes:          fixes,
		FixesPartial:   len(fixes) > 0,
		Evidence:       ev,
		CVEs:           cves,
		KEV:            kev,
		Facts:          facts,
		Substance:      sortedUniq(substance),
	})
}

// scoopBy names the programs among paths that scoop installed, in its own
// folder in the account's profile.
func scoopBy(paths []string) []string {
	var out []string
	for _, p := range paths {
		if strings.Contains(strings.ToLower(strings.ReplaceAll(p, "/", `\`)), `\scoop\apps\`) {
			out = append(out, filepath.Base(strings.ReplaceAll(p, `\`, "/")))
		}
	}
	return uniq(sortedCopy(out))
}

// updatersFor names whitehat's updaters other than winget that cover some of
// these programs, by where each is installed: Chocolatey's own folder, and
// the install folders of Tailscale and Docker Desktop, whose own updaters
// maker-updates runs. ids are the controls, via what each does in words, both
// in a fixed order. scoop is none of them: "Fix this" runs with administrator
// rights, and whitehat runs scoop only as the person (see scoopBy).
func updatersFor(paths []string) (ids, via []string) {
	has := map[string]bool{}
	for _, p := range paths {
		lp := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
		switch {
		case strings.Contains(lp, `\tailscale\`) || strings.Contains(lp, `\docker\docker\`):
			has["maker-updates"] = true
		case strings.Contains(lp, `\chocolatey\`):
			has["choco-updates"] = true
		}
	}
	for _, u := range []struct{ id, words string }{
		{"maker-updates", "has Tailscale and Docker Desktop install their makers' newest builds"},
		{"choco-updates", "has Chocolatey update what it installed"},
	} {
		if has[u.id] {
			ids, via = append(ids, u.id), append(via, u.words)
		}
	}
	return ids, via
}

package assess

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
)

// outside reports what the newest network scan saw of a host. The host's own
// inventory says which ports are listening; the scan says which of them
// really answer from another machine, after every firewall in between.
func (r *run) outside(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	sc := r.in.Scan
	if sc == nil {
		return
	}
	scanner := feeds.Clean(sc.Scanner)
	maxAge := time.Duration(r.in.Charter.Rules.MaxSnapshotAgeDays) * 24 * time.Hour
	if age := r.in.Now.Sub(sc.StartedAt); age > maxAge {
		r.check(h.Name, "outside view", "skip", fmt.Sprintf("the newest network scan is %d days old; run: whitehat scan", int(age.Hours()/24)))
		return
	}
	when := sc.StartedAt.Format("2006-01-02 15:04 UTC")
	ev := r.evidence(Evidence{
		ID: "scan:" + scanner, Kind: "scan",
		Summary: fmt.Sprintf("nmap %s TCP connect scan from %s, started %s (%s)", feeds.Clean(sc.Nmap.Version), scanner, when, scan.Coverage),
		Source:  sc.File, Retrieved: sc.StartedAt.Format(time.RFC3339), SHA256: sc.SHA256,
	})
	// Which program is behind a port, according to the host itself.
	behind := map[int]string{}
	for _, row := range s.Rows("listening_ports") {
		if p, err := strconv.Atoi(row["port"]); err == nil && row["protocol"] == "6" && row["process"] != "" {
			behind[p] = row["process"]
		}
	}
	scanned, open := 0, 0
	sev := ""
	var lines, failed []string
	facts := map[string]string{"scanner": scanner}
	risky := false
	for _, t := range sc.Targets {
		if t.Host != h.Name {
			continue
		}
		if t.Error != "" {
			failed = append(failed, t.Address+": "+feeds.Clean(t.Error))
			continue
		}
		scanned++
		open += len(t.Open)
		ports := make([]string, len(t.Open))
		for i, p := range t.Open {
			ports[i] = strconv.Itoa(p)
		}
		summary := "none open"
		if len(ports) > 0 {
			summary = "open " + strings.Join(ports, ", ")
		}
		v.Outside = append(v.Outside, fmt.Sprintf("From %s to %s (%s), %s: %s; %d closed, %d gave no answer", scanner, t.Address, scopeLabel[t.Scope], when, summary, t.Closed, t.Filtered))
		for _, p := range t.Open {
			if exp, ok := r.in.Charter.Expected(h.Name, p, "tcp"); ok && bindAllows(exp.Bind, t.Scope) {
				continue
			}
			line := fmt.Sprintf("%d/tcp on %s (%s", p, t.Address, scopeLabel[t.Scope])
			if proc := behind[p]; proc != "" {
				line += "; process " + proc
			}
			line += ")"
			s2 := "low"
			pk := "tcp/" + strconv.Itoa(p)
			if p >= 5900 && p <= 5910 {
				pk = "tcp/5900"
			}
			if rk, ok := riskyPorts[pk]; ok {
				risky = true
				s2 = rk.sev
				if t.Scope == "tailnet" {
					s2 = lowerSev(s2)
				}
				line += ": " + rk.name + " " + rk.why
			}
			sev = maxSev(sev, s2)
			lines = append(lines, line)
			facts["port_"+strconv.Itoa(p)] = t.Address
		}
	}
	if scanned == 0 {
		note := "not scanned from " + scanner
		if len(failed) > 0 {
			note = "the scan failed: " + strings.Join(failed, "; ")
		} else {
			for _, sk := range sc.Skipped {
				if strings.HasPrefix(sk, h.Name+":") || strings.HasPrefix(sk, h.Name+" ") {
					note += "; " + feeds.Clean(sk)
				}
			}
		}
		r.check(h.Name, "outside view", "skip", note)
		return
	}
	r.cover(fmt.Sprintf("The outside view comes from one place (%s) and covers %s.", scanner, scan.Coverage))
	if len(lines) == 0 {
		r.check(h.Name, "outside view", "pass", fmt.Sprintf("%s answering from %s, all listed in the charter", plural(open, "port", "ports"), scanner))
		return
	}
	evidence := []string{ev, "charter:expected-listeners"}
	if risky {
		evidence = append(evidence, r.ruleEv("risky-ports",
			"whitehat's built-in list of services that should not face the network without a reason", "internal/assess/common.go"))
	}
	if s.Has("listening_ports") {
		evidence = append(evidence, r.snapEv(s, "listening_ports"))
	}
	r.check(h.Name, "outside view", "fail", fmt.Sprintf("%s answering from %s that the charter does not list", plural(len(lines), "port", "ports"), scanner))
	r.add(Finding{
		Key: "outside/" + h.Name, Host: h.Name, Category: "exposure", Severity: bump(sev, h.Criticality, "critical"),
		Title: fmt.Sprintf("%s on %s %s from %s and %s not in the charter", plural(len(lines), "port", "ports"), h.Name,
			map[bool]string{true: "answers", false: "answer"}[len(lines) == 1], scanner, map[bool]string{true: "is", false: "are"}[len(lines) == 1]),
		Detail: "A network scan from " + scanner + " on " + when + " connected to these ports. Unlike the list of listening ports, this is confirmed: no firewall between " + scanner + " and " + h.Name + " blocks them. Any other device on the same network can probably reach them too.\n- " + strings.Join(lines, "\n- "),
		Recommendation: "For each port: if other machines need it, add it to Expected listeners in the charter. If not, block it in the firewall on " + h.Name +
			" or turn the service off, then run `whitehat scan` again to confirm it no longer answers.",
		Evidence: evidence,
		Facts:    facts,
	})
}

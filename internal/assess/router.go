package assess

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/router"
	"whitehat/internal/upnp"
)

// routerMost is the most forwards that get a finding of their own.
const routerMost = 20

// forwardRisky are services that should never be forwarded from the internet,
// on top of riskyPorts: what attackers try first on every address they find.
var forwardRisky = map[string]risk{
	"tcp/22":   {"high", "SSH", "is tried with guessed passwords from all over the internet all day long"},
	"tcp/139":  {"critical", "Windows file sharing (NetBIOS)", "was never meant for the internet"},
	"tcp/445":  {"critical", "Windows file sharing (SMB)", "is how WannaCry and other worms spread from computer to computer"},
	"tcp/3389": {"high", "Remote Desktop", "is one of the most attacked services on the internet, and a way in for ransomware gangs"},
}

// homeRouter turns what the round last read from the home router into
// findings: UPnP switched on, and each port the router forwards from the
// internet to a computer at home that the charter does not expect. The
// findings belong to the host that asked the router: Fix this runs there.
func (r *run) homeRouter() {
	rd := r.in.Router
	if rd == nil {
		return
	}
	h, ok := r.in.Charter.Host(rd.Host)
	if !ok {
		return // read on a computer this charter does not name
	}
	const name = "home router"
	if age := r.in.Now.Sub(rd.At); age > router.Stale {
		r.check(h.Name, name, "skip", "the home router was last asked on "+rd.At.UTC().Format("2006-01-02")+", more than 3 days ago; the agent's round asks it once a day")
		return
	}
	if !rd.UPnP {
		if rd.Problem != "" {
			r.check(h.Name, name, "skip", "the home router could not be asked: "+rd.Problem)
			return
		}
		r.check(h.Name, name, "pass", "no router at home answered the search for UPnP: it is off, so no program at home can open a port to the internet by itself")
		return
	}
	ev := r.evidence(Evidence{
		ID: "router:" + h.Name, Kind: "router",
		Summary: fmt.Sprintf("the home router's list of forwards, as %s read it on %s (%d forwards)", h.Name, rd.At.UTC().Format("2006-01-02 15:04 UTC"), len(rd.Forwards)),
		Source:  rd.File, Retrieved: rd.At.UTC().Format(time.RFC3339), SHA256: rd.SHA256,
	})
	who := "the home router"
	if rd.Name != "" {
		who = "the home router (" + rd.Name + ")"
	}
	page := routerPage(rd.Location)

	var open, expected, off []upnp.Forward
	for _, f := range rd.Forwards {
		switch {
		case !f.Enabled:
			off = append(off, f)
		case r.forwardExpected(f):
			expected = append(expected, f)
		default:
			open = append(open, f)
		}
	}
	sort.Slice(open, func(i, j int) bool {
		ri, rj := sevRank[forwardSeverity(open[i])], sevRank[forwardSeverity(open[j])]
		if ri != rj {
			return ri > rj
		}
		if open[i].Protocol != open[j].Protocol {
			return open[i].Protocol < open[j].Protocol
		}
		return open[i].ExternalPort < open[j].ExternalPort
	})

	sev := "low"
	if len(open) > 0 {
		sev = "medium"
	}
	r.add(Finding{
		Key: "router/" + h.Name + "/upnp-on", Host: h.Name, Category: "network", Severity: sev,
		Title: "The home router lets any program at home open ports to the internet (UPnP)",
		Detail: fmt.Sprintf("%s answered whitehat's search from %s and offers UPnP, a feature with which any program on any computer or device at home can open a port from the internet to itself, without asking anyone and without a password. Malware uses it to make an infected computer reachable from outside. The router forwards %s now.",
			upFirst(who), h.Name, plural(len(rd.Forwards), "port", "ports")),
		Recommendation: "Switch UPnP off in the router's settings: open " + page + " in a web browser, sign in with the router's own password, and look for UPnP, most often under Advanced, NAT or Network. " +
			"A game console or a video call may then need one port opened by hand in the same settings; open only that one. whitehat cannot switch UPnP off for you: a router takes that only from its own page.",
		Evidence:  []string{ev},
		Facts:     map[string]string{"router": rd.Name, "forwards": strconv.Itoa(len(rd.Forwards))},
		Substance: []string{"UPnP is on in the home router"},
	})
	for i, f := range open {
		if i >= routerMost {
			break
		}
		r.add(r.forwardFinding(h.Name, f, ev, who))
	}
	note := fmt.Sprintf("UPnP is on; %s forwarded", plural(len(rd.Forwards), "port", "ports"))
	if len(expected) > 0 {
		note += fmt.Sprintf(", %d of them as the charter expects", len(expected))
	}
	if len(off) > 0 {
		note += fmt.Sprintf(", %d switched off in the router", len(off))
	}
	if len(open) > routerMost {
		note += fmt.Sprintf("; %d more without a finding of their own", len(open)-routerMost)
	}
	if rd.Skipped > 0 {
		note += fmt.Sprintf("; %d entries could not be read", rd.Skipped)
	}
	if rd.Problem != "" {
		note += "; " + rd.Problem
	}
	r.check(h.Name, name, "fail", note)
}

// forwardFinding is the finding for one forward nobody said they expect.
func (r *run) forwardFinding(host string, f upnp.Forward, ev, who string) Finding {
	proto := strings.ToLower(f.Protocol)
	to := f.InternalClient
	target := r.hostOf(f.InternalClient)
	if target != "" {
		to += " (" + target + ")"
	}
	what := ""
	if rk, ok := forwardRisk(f); ok {
		what = " Port " + strconv.Itoa(f.InternalPort) + " is " + rk.name + ", which " + rk.why + "."
	}
	from := "anyone on the internet"
	if f.RemoteHost != "" {
		from = "the internet address " + f.RemoteHost + " only"
	}
	by := "The program that opened it did not name itself."
	if f.Description != "" {
		by = "The program that opened it called it \"" + f.Description + "\"."
	}
	lasts := "It stays until someone removes it."
	if f.LeaseSeconds > 0 {
		lasts = "It ends by itself in " + leaseWords(f.LeaseSeconds) + ", unless the program asks for it again."
	}
	detail := fmt.Sprintf("%s sends what %s sends to %s port %d of your internet address on to %s, port %d. %s %s%s Nothing in the charter says this port is meant to be reachable from the internet.",
		upFirst(who), from, f.Protocol, f.ExternalPort, to, f.InternalPort, by, lasts, what)
	rec := "If you do not know what opened it, press Fix this: whitehat asks the router to remove this forward, and Undo puts it back. " +
		"A program that uses UPnP can open it again: then find that program on " + nonEmpty(target, f.InternalClient) + " and stop it, or switch UPnP off in the router. " +
		"If you want it, say so: answer \"I expect this\", or list the port in the charter's expected listeners with bind internet."
	return Finding{
		Key:  fmt.Sprintf("router/%s/forward-%s-%d", host, proto, f.ExternalPort),
		Host: host, Category: "network", Severity: forwardSeverity(f),
		Title:          fmt.Sprintf("The home router forwards %s port %d from the internet to %s", f.Protocol, f.ExternalPort, to),
		Detail:         detail,
		Recommendation: rec,
		Evidence:       []string{ev, "charter:expected-listeners"},
		Facts: map[string]string{"protocol": f.Protocol, "external_port": strconv.Itoa(f.ExternalPort), "internal_client": f.InternalClient,
			"internal_port": strconv.Itoa(f.InternalPort), "description": f.Description, "remote_host": f.RemoteHost},
		Substance: []string{fmt.Sprintf("the router forwards %s port %d from %s to %s port %d", f.Protocol, f.ExternalPort, nonEmpty(f.RemoteHost, "the internet"), f.InternalClient, f.InternalPort)},
		Fixes:     []Fix{{"router-close", fmt.Sprintf("%s/%d", proto, f.ExternalPort)}},
	}
}

// forwardExpected says whether the charter expects this port at home to be
// reachable from the internet: a listener row with bind internet for the host
// the forward goes to.
func (r *run) forwardExpected(f upnp.Forward) bool {
	host := r.hostOf(f.InternalClient)
	if host == "" {
		return false
	}
	l, ok := r.in.Charter.Expected(host, f.InternalPort, strings.ToLower(f.Protocol))
	return ok && strings.EqualFold(l.Bind, "internet")
}

// forwardRisk is what is known about the service on the port at home.
func forwardRisk(f upnp.Forward) (risk, bool) {
	k := strings.ToLower(f.Protocol) + "/" + strconv.Itoa(f.InternalPort)
	if rk, ok := forwardRisky[k]; ok {
		return rk, true
	}
	rk, ok := riskyPorts[k]
	return rk, ok
}

// forwardSeverity: a port forwarded to anyone on the internet is medium, a
// known risky service high or worse, and one step lower when the router
// accepts a single internet address only.
func forwardSeverity(f upnp.Forward) string {
	sev := "medium"
	if rk, ok := forwardRisk(f); ok && sevRank[rk.sev] > sevRank["medium"] {
		sev = rk.sev
	} else if ok {
		sev = "high"
	}
	if f.RemoteHost != "" {
		sev = map[string]string{"critical": "high", "high": "medium", "medium": "low"}[sev]
	}
	return sev
}

// routerPage is the address of the router's own settings page, from where
// its description was read.
func routerPage(location string) string {
	u, err := url.Parse(location)
	if err != nil || u.Hostname() == "" {
		return "the router's settings page (its address is printed on the router)"
	}
	return "http://" + u.Hostname()
}

// leaseWords says a time left in plain words.
func leaseWords(s int) string {
	d := time.Duration(s) * time.Second
	switch {
	case d >= 48*time.Hour:
		return plural(int(d/(24*time.Hour)), "day", "days")
	case d >= 2*time.Hour:
		return plural(int(d/time.Hour), "hour", "hours")
	}
	return plural(max(1, int(d/time.Minute)), "minute", "minutes")
}

func upFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

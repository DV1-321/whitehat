package assess

import "sort"

// Risk says where a finding stands in the order "fix this first", and why.
// The order is a fixed rule, written here; no model takes part.
//
//  1. A weakness that is used in real attacks (on CISA's list).
//  2. A weakness likely to be attacked soon (EPSS at or above the charter's
//     threshold).
//  3. Everything else of medium severity or worse.
//
// Within each of the three: the worse severity first, then the host that more
// of the network can reach, then the higher EPSS, then the more critical host.
type Risk struct {
	Order     int     `json:"order"`
	Exploited bool    `json:"exploited,omitempty"`
	EPSS      float64 `json:"epss,omitempty"`
	// Reach is how far the host's listeners can be reached from: public, any
	// (every network the host is on), lan, tailnet, or "" for none seen. It
	// is about the host, not about the weak program: whitehat cannot tell
	// which program a listener exposes.
	Reach string `json:"reach,omitempty"`
}

var reachRank = map[string]int{"public": 4, "any": 3, "lan": 2, "tailnet": 1}

// Why says in words why a finding stands where it does.
func (k *Risk) Why() string {
	var parts []string
	if k.Exploited {
		parts = append(parts, "used in real attacks (CISA)")
	}
	if k.EPSS > 0 {
		parts = append(parts, "EPSS "+trim3(k.EPSS))
	}
	switch k.Reach {
	case "public":
		parts = append(parts, "the host listens on a public address")
	case "any":
		parts = append(parts, "the host listens on every network it is on")
	case "lan":
		parts = append(parts, "the host listens on the local network")
	case "tailnet":
		parts = append(parts, "the host listens on the tailnet")
	}
	if len(parts) == 0 {
		return "by severity"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
}

func trim3(f float64) string {
	n := int(f*1000 + 0.5)
	d := []byte{'0', '.', byte('0' + n/100%10), byte('0' + n/10%10), byte('0' + n%10)}
	if n >= 1000 {
		return "1.000"
	}
	return string(d)
}

// rank gives every finding worth ranking its place in the order.
func (r *run) rank() {
	res := r.res
	threshold := r.in.Charter.Rules.EPSSThreshold
	reach := map[string]string{}
	for name, v := range res.Hosts {
		for _, l := range v.Listeners {
			if reachRank[l.Scope] > reachRank[reach[name]] {
				reach[name] = l.Scope
			}
		}
	}
	type item struct {
		i, tier int
	}
	var items []item
	for i := range res.Findings {
		f := &res.Findings[i]
		k := &Risk{Exploited: len(f.KEV) > 0, Reach: reach[f.Host]}
		for _, c := range f.CVEs {
			if sc, ok := r.in.Feeds.EPSS.Get(c); ok && sc.Score > k.EPSS {
				k.EPSS = sc.Score
			}
		}
		tier := 2
		switch {
		case k.Exploited:
			tier = 0
		case threshold > 0 && k.EPSS >= threshold:
			tier = 1
		case sevRank[f.Severity] < sevRank["medium"]:
			continue
		}
		f.Risk = k
		items = append(items, item{i, tier})
	}
	sort.SliceStable(items, func(a, b int) bool {
		x, y := items[a], items[b]
		fa, fb := res.Findings[x.i], res.Findings[y.i]
		if x.tier != y.tier {
			return x.tier < y.tier
		}
		if sevRank[fa.Severity] != sevRank[fb.Severity] {
			return sevRank[fa.Severity] > sevRank[fb.Severity]
		}
		if reachRank[fa.Risk.Reach] != reachRank[fb.Risk.Reach] {
			return reachRank[fa.Risk.Reach] > reachRank[fb.Risk.Reach]
		}
		if fa.Risk.EPSS != fb.Risk.EPSS {
			return fa.Risk.EPSS > fb.Risk.EPSS
		}
		return false // the order of the findings: host criticality, host, key
	})
	for n, it := range items {
		res.Findings[it.i].Risk.Order = n + 1
	}
}

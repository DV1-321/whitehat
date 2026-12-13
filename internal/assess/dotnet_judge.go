package assess

import (
	"sort"
	"strings"

	"whitehat/internal/feeds"
	"whitehat/internal/winver"
)

// How the .NET Framework updates of one computer are judged.
//
// Microsoft lists, for one Windows version, one or more .NET Framework
// products, each with updates of its own:
//   - products whose updates change a .NET version line in common (3.5 AND
//     4.8, and 3.5 AND 4.8.1, on Windows 10) are alternatives: a computer has
//     one of them;
//   - products with no line in common (3.5, and 4.8.1, on Windows 11 version
//     26H1) are separate packages, each needing its own update.
//
// whitehat does not read which .NET Framework is installed. A product counts
// as there when one of its updates is in the list of installed updates;
// Windows keeps only the newest update of a package there, so that update is
// where the package stands. 4.8.1 is on every Windows 11 and is judged even
// without one.

// dotnetJudge holds what one computer's .NET Framework updates are judged by.
type dotnetJudge struct {
	cat       map[string][]dotnetKB
	inst      map[string]installedUpdate
	owned     map[string]bool    // products with an update installed
	top       map[string]string  // product: newest version line it changes
	together  map[[2]string]bool // products with updates in the same month
	slot      map[string]int     // product: its package (see dotnetSlots)
	slotOwned map[int]bool       // packages with an update installed
	slotMust  map[int]bool       // packages always there (4.8.1 on Windows 11)
	// unknown are installed updates newer than every downloaded release and
	// named in none: perhaps a newer .NET Framework update, which takes the
	// place of the older one in the list. A package without an update the
	// releases name is then not judged, and lands in unsure.
	unknown []string
	unsure  map[int]bool
}

func newDotnetJudge(docs []*feeds.MSRCDoc, osName string, cat map[string][]dotnetKB, inst map[string]installedUpdate, newest string) *dotnetJudge {
	j := &dotnetJudge{cat: cat, inst: inst, owned: map[string]bool{}, top: map[string]string{}, together: dotnetTogether(cat),
		slot: dotnetSlots(cat), slotOwned: map[int]bool{}, slotMust: map[int]bool{}, unsure: map[int]bool{}}
	for p, kbs := range cat {
		j.top[p] = dotnetTop(kbs)
		for _, k := range kbs {
			if _, ok := inst[k.kb]; ok {
				j.owned[p] = true
			}
		}
	}
	win11 := strings.HasPrefix(osName, "Windows 11")
	for p, n := range j.slot {
		if j.owned[p] {
			j.slotOwned[n] = true
		}
		if win11 && strings.Contains(p, "4.8.1") {
			j.slotMust[n] = true
		}
	}
	j.unknown = unknownRecentUpdates(docs, inst, newest)
	return j
}

// have lists the installed updates the releases name, as "KB…".
func (j *dotnetJudge) have() []string {
	var out []string
	for _, kbs := range j.cat {
		for _, k := range kbs {
			if _, ok := j.inst[k.kb]; ok {
				out = append(out, "KB"+k.kb)
			}
		}
	}
	return uniq(sortedCopy(out))
}

// renamed reports whether a and b are the old and the new name of one product.
// Microsoft renamed some ("3.5 AND 4.7.2" became "3.5 AND
// 4.6.2/4.7/4.7.1/4.7.2"): two products are taken for one when they change the
// same newest version line and never got updates in the same month. 4.8 and
// 4.8.1, updated side by side, are not.
func (j *dotnetJudge) renamed(a, b string) bool {
	return a != b && j.top[a] == j.top[b] && !j.together[[2]string{a, b}]
}

// ownedAs reports whether p is a product the computer has, under this name or
// an earlier one.
func (j *dotnetJudge) ownedAs(p string) bool {
	for o := range j.owned {
		if o == p || j.renamed(o, p) {
			return true
		}
	}
	return false
}

// present reports whether a package is judged: one the computer has an update
// for, or one always there. A computer with none of the updates the releases
// name has all its packages judged.
func (j *dotnetJudge) present(n int) bool {
	return (len(j.slotOwned) == 0 && len(j.slotMust) == 0) || j.slotOwned[n] || j.slotMust[n]
}

// done reports whether an update the computer has brings what n needs. An
// update of a product under its old name counts for the new one.
func (j *dotnetJudge) done(n dotnetNeed) bool {
	if _, ok := j.inst[n.kb]; ok {
		return true
	}
	for p, kbs := range j.cat {
		if p != n.product && !j.renamed(p, n.product) {
			continue
		}
		for _, k := range kbs {
			if _, ok := j.inst[k.kb]; ok && sameOrNewer(k.fixed, n.fixed) {
				return true
			}
		}
	}
	return false
}

// judged returns, of one CVE's needs in one package, those judged. Where the
// computer has an update of the package, only the product it has is judged,
// so an update for one it does not have (4.8 beside 4.8.1) is not asked for;
// when the release lists that product under a new name, the new name is.
// ok is false when the package cannot be judged (see unknown).
func (j *dotnetJudge) judged(n int, list []dotnetNeed, listed map[string]bool) (out []dotnetNeed, ok bool) {
	if !j.slotOwned[n] {
		if len(j.unknown) > 0 {
			j.unsure[n] = true
			return nil, false
		}
		return list, true
	}
	byName := false
	for p := range j.owned {
		if j.slot[p] == n && listed[p] {
			byName = true
		}
	}
	for _, x := range list {
		if j.owned[x.product] || (!byName && j.ownedAs(x.product)) {
			out = append(out, x)
		}
	}
	return out, true
}

// open returns what a CVE needs that the computer does not have: in each
// package it has, the updates of which none is installed. listed are the
// products the CVE's release names updates for.
func (j *dotnetJudge) open(needs []dotnetNeed, listed map[string]bool) []dotnetNeed {
	bySlot := map[int][]dotnetNeed{}
	for _, n := range needs {
		if sl := j.slot[n.product]; j.present(sl) {
			bySlot[sl] = append(bySlot[sl], n)
		}
	}
	var out []dotnetNeed
	for sl, list := range bySlot {
		if judged, ok := j.judged(sl, list, listed); ok && !j.settled(judged) {
			out = append(out, judged...)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].product+out[a].kb < out[b].product+out[b].kb })
	return out
}

// settled reports whether one of the updates is done, or none is needed.
func (j *dotnetJudge) settled(list []dotnetNeed) bool {
	if len(list) == 0 {
		return true
	}
	for _, n := range list {
		if j.done(n) {
			return true
		}
	}
	return false
}

// rank orders products for naming: the one the computer has, then its new
// name, then 4.8.1 (what current Windows ships), then the others.
func (j *dotnetJudge) rank(p string) int {
	switch {
	case j.owned[p]:
		return 0
	case j.ownedAs(p):
		return 1
	case strings.Contains(p, "4.8.1"):
		return 2
	}
	return 3
}

func (j *dotnetJudge) sortByRank(list []dotnetNeed) {
	sort.Slice(list, func(a, b int) bool {
		if x, y := j.rank(list[a].product), j.rank(list[b].product); x != y {
			return x < y
		}
		return list[a].product < list[b].product
	})
}

// choose names the updates to install. .NET Framework updates are cumulative
// too: per product, the newest update missing brings every fix. Each package
// missing one gets one pick; the other products of a package are the
// alternatives, for a computer that has one of those instead.
func (j *dotnetJudge) choose(miss []dotnetMissing) (picks, alts []dotnetNeed) {
	bySlot := map[int]map[string][]dotnetNeed{}
	for _, m := range miss {
		for _, n := range m.needs {
			sl := j.slot[n.product]
			if bySlot[sl] == nil {
				bySlot[sl] = map[string][]dotnetNeed{}
			}
			bySlot[sl][n.product] = append(bySlot[sl][n.product], n)
		}
	}
	for _, prods := range bySlot {
		var best []dotnetNeed
		for _, needs := range prods {
			best = append(best, newestNeed(needs))
		}
		j.sortByRank(best)
		picks = append(picks, best[0])
		alts = append(alts, best[1:]...)
	}
	j.sortByRank(picks)
	j.sortByRank(alts)
	return picks, alts
}

// dotnetTogether returns the pairs of products that got updates in the same
// month. Neither the list of products of a release says that (it may still
// list one it no longer updates) nor which releases name an update (Microsoft
// revises older releases to name newer updates, under the new names).
func dotnetTogether(cat map[string][]dotnetKB) map[[2]string]bool {
	byMonth := map[string][]string{}
	for p, kbs := range cat {
		for _, k := range kbs {
			byMonth[k.month] = append(byMonth[k.month], p)
		}
	}
	out := map[[2]string]bool{}
	for _, ps := range byMonth {
		for _, a := range ps {
			for _, b := range ps {
				out[[2]string{a, b}] = true
			}
		}
	}
	return out
}

// dotnetNamed returns the products of prods that a release names updates for.
func dotnetNamed(d *feeds.MSRCDoc, prods map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, vu := range d.Vulns {
		for _, n := range dotnetNeeds(vu, prods, d.ID) {
			out[n.product] = true
		}
	}
	return out
}

func allFixed(kbs []dotnetKB) []string {
	var out []string
	for _, k := range kbs {
		out = append(out, k.fixed...)
	}
	return out
}

// dotnetTop returns the newest .NET version line a product's updates change
// ("4.8" for 3.5 AND 4.8.1, "3.0" for 3.5 alone).
func dotnetTop(kbs []dotnetKB) string {
	top := ""
	for line := range dotnetLines(allFixed(kbs)) {
		if top == "" || winver.CompareBuild(line, top) > 0 {
			top = line
		}
	}
	return top
}

// dotnetSlots sorts the .NET Framework products of one Windows version into
// packages: products whose updates change a version line in common share one.
// The number of a package means nothing but which products share it.
func dotnetSlots(cat map[string][]dotnetKB) map[string]int {
	names := make([]string, 0, len(cat))
	for p := range cat {
		names = append(names, p)
	}
	sort.Strings(names)
	parent := make([]int, len(names))
	for i := range parent {
		parent[i] = i
	}
	root := func(i int) int {
		for parent[i] != i {
			i = parent[i]
		}
		return i
	}
	first := map[string]int{} // version line: the first product changing it
	for i, p := range names {
		for line := range dotnetLines(allFixed(cat[p])) {
			if k, ok := first[line]; ok {
				parent[root(i)] = root(k)
			} else {
				first[line] = i
			}
		}
	}
	out := map[string]int{}
	for i, p := range names {
		out[p] = root(i)
	}
	return out
}

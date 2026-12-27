// Package doctor checks whitehat's own setup: the charter, the tools it runs,
// the threat data, and how old the collectors and inventories are. It reads
// and reports; it installs, updates and repairs nothing. Each problem comes
// with the command a person can run to fix it.
package doctor

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/remediate"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
	"whitehat/internal/watch"
	"whitehat/internal/wording"
)

// Limits after which doctor calls something old.
const (
	FeedDays      = 7
	InventoryDays = 7
)

// msrcPart begins the name of each part of Microsoft's data, and usnPart that
// of Ubuntu's notices, one part for each release.
const msrcPart, usnPart = "msrc/", "usn/"

// Item is one thing doctor looked at.
type Item struct {
	Status string // ok, warn, fail, info
	Name   string
	Note   string
	Fix    string // what a person can do; empty when nothing is needed
}

// Options say what to check. Probes can be replaced in tests.
type Options struct {
	Env, Data string
	Version   string // of the running whitehat
	Now       time.Time
	Osquery   func(context.Context) (path, version string, err error)
	Nmap      func() (string, error)
	Problem   func(path string) string // why a binary's location is unsafe, or ""
	// Tasks lists whitehat's own scheduled tasks on this computer; nil: the
	// real list (internal/health). Want is the whitehat they should start;
	// "": the installed copy, or else the one that is running.
	Tasks func(context.Context) ([]health.Task, error)
	Want  string

	exists func(string) bool // whether a program file is there; nil: look (tests)
}

// Run performs every check and returns the results in a fixed order.
func Run(ctx context.Context, opt Options) []Item {
	if opt.Osquery == nil {
		opt.Osquery = collect.Probe
	}
	if opt.Nmap == nil {
		opt.Nmap = scan.Probe
	}
	if opt.Problem == nil {
		opt.Problem = collect.BinaryProblem
	}
	var out []Item
	add := func(status, name, note, fix string) {
		out = append(out, Item{status, name, feeds.Clean(note), fix})
	}
	add("info", "whitehat", fmt.Sprintf("version %s on %s/%s", opt.Version, runtime.GOOS, runtime.GOARCH), "")

	minOsq := collect.DefaultMinOsquery
	c, err := charter.Load(filepath.Join(opt.Env, "CHARTER.md"))
	if err != nil {
		add("fail", "charter", err.Error(), "edit CHARTER.md, then run: whitehat charter -env "+wording.Arg(opt.Env))
	} else {
		add("ok", "charter", fmt.Sprintf("valid: %d hosts, auto_actions: %s, emergency isolation: %s, secret contents: never read", len(c.Hosts), c.Rules.AutoActions, c.Rules.EmergencyIsolation), "")
		switch {
		case c.Seal.Tripped():
			add("fail", "seal", "broken: "+c.Seal.Why()+". The changed charter is ignored", "if the change was yours: whitehat seal -env "+wording.Arg(opt.Env))
		case c.Seal.Sealed && !c.Seal.Pinned:
			add("warn", "seal", "sealed, but the key's name is not kept beside the program, so the seal could be deleted unnoticed", "run once as an administrator: whitehat seal -env "+wording.Arg(opt.Env))
		case c.Seal.Sealed && c.Seal.PinProblem != "":
			add("warn", "seal", "sealed, but the key's name beside the program is not safe from a person without administrator rights: "+c.Seal.PinProblem, "install whitehat where only administrators can write")
		case c.Seal.Sealed:
			add("ok", "seal", "the charter is the one sealed "+c.Seal.Made.Local().Format("2006-01-02 15:04"), "")
		default:
			add("warn", "seal", "the charter is not sealed: whoever can write it can change what whitehat may do", "whitehat seal -env "+wording.Arg(opt.Env))
		}
		if c.Rules.MinOsquery != "" {
			minOsq = c.Rules.MinOsquery
		}
	}

	// Tools on this computer.
	if path, ver, err := opt.Osquery(ctx); err != nil {
		add("warn", "osquery (this computer)", err.Error(), "needed only on hosts you collect from; "+getOsquery(runtime.GOOS))
	} else if collect.CompareDotted(ver, minOsq) < 0 {
		add("fail", "osquery (this computer)", fmt.Sprintf("%s at %s is older than the minimum %s; the collector refuses to run it", ver, path, minOsq), getOsquery(runtime.GOOS))
	} else if p := opt.Problem(path); p != "" {
		add("fail", "osquery (this computer)", fmt.Sprintf("%s at %s: %s", ver, path, p), getOsquery(runtime.GOOS)+"; that puts osquery where only administrators can change it")
	} else {
		add("ok", "osquery (this computer)", fmt.Sprintf("%s at %s (minimum %s); only administrators can replace it", ver, path, minOsq), "")
	}
	if path, err := opt.Nmap(); err != nil {
		add("info", "nmap (this computer)", "not installed; only \"whitehat scan\" needs it", "")
	} else if p := opt.Problem(path); p != "" {
		add("fail", "nmap (this computer)", fmt.Sprintf("%s: %s", path, p), "reinstall nmap into its standard folder")
	} else {
		add("ok", "nmap (this computer)", "found at "+path, "")
	}

	// Threat data.
	metas := feeds.NewStore(opt.Data).Load(feeds.LoadOptions{}).Metas
	if len(metas) == 0 {
		add("fail", "threat data", "none downloaded in "+opt.Data, "run: whitehat feeds update -data "+wording.Arg(opt.Data))
	} else {
		names := make([]string, 0, len(metas))
		for n := range metas {
			names = append(names, n)
		}
		sort.Strings(names)
		var old, failed []string
		newest := time.Time{}
		// A source that was asked and had nothing newer is as current as
		// one that was downloaded.
		asked := func(m feeds.Meta) time.Time {
			if m.CheckedAt.After(m.FetchedAt) {
				return m.CheckedAt
			}
			return m.FetchedAt
		}
		// Microsoft's data is one source in monthly parts, and only the
		// newest months are asked for. A month that has left that window
		// stays on disk and is never asked for again, so the parts are as
		// current as the one asked last. The same goes for Ubuntu's notices:
		// a release that is no longer published keeps its last copy.
		msrcAt, usnAt := time.Time{}, time.Time{}
		for _, n := range names {
			if strings.HasPrefix(n, msrcPart) && asked(metas[n]).After(msrcAt) {
				msrcAt = asked(metas[n])
			}
			if strings.HasPrefix(n, usnPart) && asked(metas[n]).After(usnAt) {
				usnAt = asked(metas[n])
			}
		}
		for _, n := range names {
			m := metas[n]
			if m.FetchedAt.After(newest) {
				newest = m.FetchedAt
			}
			at := asked(m)
			if strings.HasPrefix(n, msrcPart) {
				at = msrcAt
			}
			ubuntu := strings.HasPrefix(n, usnPart)
			if ubuntu {
				at = usnAt
			}
			if !at.IsZero() && days(opt.Now, at) >= FeedDays {
				old = append(old, fmt.Sprintf("%s (%d days)", n, days(opt.Now, at)))
			}
			// One release of Ubuntu that failed while others came is one that
			// is not published any more; when all fail, all are named.
			if m.LastError != "" && !(ubuntu && m.LastErrorAt != nil && days(*m.LastErrorAt, usnAt) == 0) {
				failed = append(failed, n)
			}
		}
		switch {
		case len(old) > 0:
			add("warn", "threat data", "older than "+fmt.Sprint(FeedDays)+" days: "+strings.Join(old, ", "), "run: whitehat feeds update -data "+wording.Arg(opt.Data))
		case len(failed) > 0:
			add("warn", "threat data", "the last download failed for: "+strings.Join(failed, ", ")+"; a good copy from before is used where there is one", "run: whitehat feeds update -data "+wording.Arg(opt.Data))
		default:
			add("ok", "threat data", fmt.Sprintf("%d sources, newest fetched %s", len(names), newest.UTC().Format("2006-01-02 15:04 UTC")), "")
		}
	}

	// Each host's newest inventory: how old it is, and whether the collector
	// and osquery that made it are out of date.
	if c != nil {
		snaps, _, _ := snapshot.LoadLatest(filepath.Join(opt.Env, "inventory"), opt.Now)
		for _, h := range c.Hosts {
			name := "host " + h.Name
			if h.Collector == "none" {
				add("info", name, "the charter says no collector runs here", "")
				continue
			}
			s := snaps[h.Name]
			if s == nil {
				fix := "run \"whitehat collect\" on " + h.Name + " and copy the file to " + filepath.Join(opt.Env, "inventory")
				if h.Collector == "adb" {
					fix = "connect " + h.Name + " by USB cable and run: whitehat collect-android -env " + wording.Arg(opt.Env) + " -host " + h.Name
				}
				if h.Collector == "k8s" {
					fix = "set up the pod that reads the cluster (docs/K8S.md), or see why it wrote nothing: kubectl -n whitehat-collector get jobs"
				}
				add("fail", name, "no inventory has been collected", fix)
				continue
			}
			var notes, fixes []string
			status := "ok"
			worse := func(s string) {
				if status != "fail" {
					status = s
				}
			}
			age := days(opt.Now, s.CollectedAt)
			notes = append(notes, fmt.Sprintf("inventory %d days old", age))
			if age >= InventoryDays {
				worse("warn")
				fixes = append(fixes, "collect from "+h.Name+" again")
			}
			if v := s.Collector.Version; h.Collector == "adb" {
				// The collector for a phone is this whitehat, on this computer.
				notes = append(notes, "collected over adb by whitehat "+v)
			} else if v != opt.Version && h.Collector == "k8s" {
				worse("warn")
				notes = append(notes, fmt.Sprintf("the pod's image is whitehat %s; this whitehat is %s", v, opt.Version))
				fixes = append(fixes, "build the image of this version and apply deploy/k8s-collector again (docs/K8S.md)")
			} else if v != opt.Version {
				worse("warn")
				// The inventory says which whitehat read the host last, not
				// which one is installed there now: after an upgrade the old
				// number stays until the host is read again.
				if collect.CompareDotted(v, opt.Version) > 0 {
					notes = append(notes, fmt.Sprintf("last read by whitehat %s, newer than this whitehat (%s)", v, opt.Version))
					fixes = append(fixes, "install the newer whitehat on this computer with the install script (it checks the hash)")
				} else {
					notes = append(notes, fmt.Sprintf("last read by whitehat %s, before this whitehat (%s)", v, opt.Version))
					fixes = append(fixes, "collect from "+h.Name+" again; if it still says "+v+", install this whitehat on "+h.Name+" with the install script (it checks the hash)")
				}
			} else {
				notes = append(notes, "collector "+v)
			}
			if v := s.Osquery.Version; v != "" && collect.CompareDotted(v, minOsq) < 0 {
				worse("fail")
				notes = append(notes, fmt.Sprintf("osquery %s is older than the minimum %s", v, minOsq))
				fixes = append(fixes, "update osquery on "+h.Name)
			} else if v != "" {
				notes = append(notes, "osquery "+v)
			}
			add(status, name, strings.Join(notes, "; "), strings.Join(fixes, "; "))
		}
	}

	// The newest assessment.
	files, _ := filepath.Glob(filepath.Join(opt.Env, "reports", "*-findings.json"))
	sort.Strings(files)
	if len(files) == 0 {
		add("warn", "assessment", "none yet", "run: whitehat assess -env "+wording.Arg(opt.Env))
	} else {
		stamp := strings.TrimSuffix(filepath.Base(files[len(files)-1]), "-findings.json")
		if at, err := time.Parse("2006-01-02T1504Z", stamp); err == nil && days(opt.Now, at) >= InventoryDays {
			add("warn", "assessment", fmt.Sprintf("the newest is %d days old", days(opt.Now, at)), "run: whitehat assess -env "+wording.Arg(opt.Env))
		} else {
			add("ok", "assessment", fmt.Sprintf("%d saved, newest %s", len(files), stamp), "")
		}
	}

	// The live watch. It is optional, so "never ran" is information; one that
	// ran and went quiet is a warning, because stopping it is what an intruder
	// with administrator rights would do.
	const startWatch = "on the computer to watch, press \"Start with this computer\" on whitehat's page, or run: whitehat tasks -register"
	switch st, ok := watch.LoadStatus(opt.Env); {
	case !ok || st.Once:
		add("info", "live watch", "not running; without it whitehat sees a computer only when you collect from it", startWatch)
	case !st.Running(opt.Now):
		add("warn", "live watch", fmt.Sprintf("stopped: the last check on %s was at %s", st.Host, st.At.UTC().Format("2006-01-02 15:04 UTC")), "start it again, "+startWatch+"; if you did not stop it, find out what did")
	case st.Error != "":
		add("warn", "live watch", fmt.Sprintf("running on %s, but its last check failed: %s", st.Host, st.Error), "run: whitehat watch -once -dry-run -env "+wording.Arg(opt.Env)+" -host "+st.Host)
	case st.Level == 0 && st.Version != "" && st.Version != opt.Version:
		add("warn", "live watch", fmt.Sprintf("running on %s, but it is whitehat %s and this is %s: it was not started again after the upgrade", st.Host, st.Version, opt.Version), "stop and start the task \"whitehat live watch\" in a PowerShell window opened as administrator, or run: whitehat tasks -register")
	case st.Level > 0:
		add("fail", "live watch", fmt.Sprintf("running on %s and seeing %s of an attack", st.Host, wording.Count(len(st.Signs), "sign", "signs")), "run: whitehat watch -status -env "+wording.Arg(opt.Env))
	default:
		add("ok", "live watch", fmt.Sprintf("running on %s, every %d seconds; last check quiet; emergency_isolation: %s", st.Host, st.Interval, st.Isolation), "")
	}

	// whitehat's own scheduled tasks. A task that starts another copy, or ends
	// with an error, fails in a hidden window: this is where it is said.
	if opt.Tasks == nil {
		opt.Tasks = health.ReadTasks
	}
	if opt.Want == "" {
		self, _ := os.Executable()
		opt.Want = health.Want(self)
	}
	tasks, err := opt.Tasks(ctx)
	var named []string
	for _, t := range tasks {
		if t.Exe() != "" {
			named = append(named, strings.TrimPrefix(t.Name, "whitehat "))
		}
	}
	problems := health.Judge(tasks, opt.Want, opt.Problem, opt.exists)
	switch {
	case err != nil:
		add("warn", "scheduled tasks", "the task list could not be read: "+err.Error(), "run: whitehat tasks")
	case len(named) == 0:
		add("info", "scheduled tasks", "none registered on this computer, so nothing runs by itself here", "")
	case len(problems) > 0:
		var lines []string
		for _, p := range problems {
			lines = append(lines, p.Text())
		}
		level := "fail"
		if health.Weak(lines) {
			level = "warn" // they run; they should only be registered again
		}
		add(level, "scheduled tasks", strings.Join(lines, "; "), health.Fix)
	default:
		add("ok", "scheduled tasks", fmt.Sprintf("%d (%s): each starts the installed whitehat, and none ended with an error", len(named), strings.Join(named, ", ")), "")
	}
	// The agent's round and acting alone leave a file each time they run. One
	// that went quiet while its task is registered did not run, whatever the
	// task list says.
	has := func(name string) bool {
		for _, t := range tasks {
			if t.Name == name && t.Exe() != "" {
				return true
			}
		}
		return false
	}
	if r, ok := agent.Last(opt.Env); ok && opt.Now.Sub(r.At) > health.RoundQuiet {
		add("warn", "agent round", "the last round was at "+r.At.UTC().Format("2006-01-02 15:04 UTC")+", more than a day ago", "run: whitehat agent -env "+wording.Arg(opt.Env)+"   and read what it answers; then: whitehat tasks")
	} else if ok {
		add("ok", "agent round", "last round "+r.At.UTC().Format("2006-01-02 15:04 UTC"), "")
	} else if has(health.RoundTask) {
		add("warn", "agent round", "a task for it is registered, but no round is recorded in this folder", "run: whitehat agent -env "+wording.Arg(opt.Env)+"   and read what it answers")
	}
	if c != nil && c.Rules.AutoActions == "safe" {
		if r, ok := remediate.LastRun(opt.Env); !ok {
			add("warn", "acting alone", "the charter allows it (auto_actions: safe), but no run is recorded", "press \"Start with this computer\" on whitehat's page, or run: whitehat tasks -register")
		} else if opt.Now.Sub(r.At) > health.RoundQuiet {
			add("warn", "acting alone", "the charter allows it, but the last run was at "+r.At.UTC().Format("2006-01-02 15:04 UTC")+", more than a day ago", "run: whitehat tasks   and, elevated: whitehat remediate -apply -auto -env "+wording.Arg(opt.Env))
		} else {
			add("ok", "acting alone", "last run "+r.At.UTC().Format("2006-01-02 15:04 UTC"), "")
		}
	}

	add("info", "not checked", "whether a newer release of whitehat, osquery or nmap exists: doctor does not use the network. It compares against the charter's minimum osquery version and against this whitehat.", "")
	return out
}

// getOsquery is how osquery comes onto a computer.
func getOsquery(goos string) string {
	if goos == "linux" || goos == "darwin" {
		return "run: sudo whitehat install"
	}
	return "run whitehat's setup program, which brings osquery: " + feeds.ReleasesPage
}

func days(now, t time.Time) int { return int(now.Sub(t).Hours() / 24) }

// Print writes the results as plain text and reports whether anything failed.
func Print(w io.Writer, items []Item) (failed bool) {
	n := map[string]int{}
	for _, it := range items {
		n[it.Status]++
		fmt.Fprintf(w, "[%-4s] %s: %s\n", it.Status, it.Name, it.Note)
		if it.Fix != "" {
			fmt.Fprintf(w, "         to fix: %s\n", it.Fix)
		}
	}
	fmt.Fprintf(w, "\n%d ok, %d to look at, %d failed. Doctor changed nothing.\n", n["ok"], n["warn"], n["fail"])
	return n["fail"] > 0
}

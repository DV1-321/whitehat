// Package trim removes old dated files from an environment folder so it does
// not grow without limit, and holds back anything near a recorded incident.
//
// What it may remove, and nothing else:
//   - reports/<time>-report.md, -report.pdf, -findings.json and
//     reports/<date>-daily|weekly|monthly.md|.pdf
//   - inventory/<host>-<time>.json snapshots
//   - investigations/<time>-<id>.json, the records of a model's lookups
//   - briefings/<time>-<id>.json, the briefings whitehat wrote by itself
//   - lines of watch-alerts.jsonl
//
// What it never removes: CHARTER.md, the initial assessment, the overview
// page, the remediation and isolation records, the owner's decisions
// (decisions/, kept until the owner forgets them), the newest two assessments, the
// newest two snapshots of each host, alerts of level 2, and any file whose
// name it does not recognise. The age of a file is read from its name.
//
// Incidents. A recorded incident is a level-2 alert of the live watch (two or
// more signs of an attack), a use of "whitehat isolate", or a case file
// (cases/, which trim never touches). Everything dated
// from HoldBefore before an incident to HoldAfter after it is kept, however
// old. While the computer is still isolated, nothing at all is removed.
package trim

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/incident"
	"whitehat/internal/isolate"
	"whitehat/internal/safefile"
	"whitehat/internal/watch"
)

const (
	HoldBefore = 30 * 24 * time.Hour
	HoldAfter  = 7 * 24 * time.Hour
	keepNewest = 2
)

// Options for Run.
type Options struct {
	Env    string
	Days   int // retention; the charter's log_retention_days
	Now    time.Time
	DryRun bool // report what would be removed and remove nothing
}

// Result says what was (or would be) removed and why anything was held.
type Result struct {
	Removed      []string // paths relative to the environment folder
	AlertLines   int      // lines dropped from the alerts file
	Held         int      // old files kept because of an incident
	Incidents    []time.Time
	Suspended    string // non-empty: nothing was removed, and why
	Problems     []string
	BytesRemoved int64
}

var (
	reportRe   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{4}Z)-(report\.md|report\.pdf|findings\.json)$`)
	digestRe   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})-(daily|weekly|monthly)\.(md|pdf)$`)
	snapshotRe = regexp.MustCompile(`^(.+)-(\d{8}T\d{6}Z)\.json$`)
	inquiryRe  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{4}Z)-[0-9a-f]{16}\.json$`)
)

type candidate struct {
	rel   string
	at    time.Time
	group string // files sharing a group and time count once towards keepNewest
}

// Run trims the environment folder.
func Run(opt Options) Result {
	var res Result
	if opt.Days < 1 {
		res.Suspended = "no retention period is set"
		return res
	}
	iso := isolate.Load(opt.Env)
	if iso.Active {
		res.Suspended = "this computer is isolated (an incident is open); nothing is removed until it is reconnected"
		return res
	}
	alerts, alertBytes, alertProblem := readAlerts(opt.Env)
	if alertProblem != "" {
		// Without the alerts the incidents are unknown, so nothing is safe to remove.
		res.Suspended = alertProblem
		return res
	}
	if !iso.At.IsZero() {
		res.Incidents = append(res.Incidents, iso.At)
	}
	for _, l := range alerts {
		if l.ok && l.alert.Level >= 2 {
			res.Incidents = append(res.Incidents, l.alert.At)
		}
	}
	// A case file (internal/incident) is an incident too, whatever opened it.
	res.Incidents = append(res.Incidents, incident.Times(opt.Env)...)
	sort.Slice(res.Incidents, func(i, j int) bool { return res.Incidents[i].Before(res.Incidents[j]) })
	held := func(t time.Time) bool {
		for _, inc := range res.Incidents {
			if !t.Before(inc.Add(-HoldBefore)) && !t.After(inc.Add(HoldAfter)) {
				return true
			}
		}
		return false
	}
	cutoff := opt.Now.Add(-time.Duration(opt.Days) * 24 * time.Hour)

	var cands []candidate
	cands = append(cands, list(opt.Env, "reports", &res, func(name string) (time.Time, string, bool) {
		if m := reportRe.FindStringSubmatch(name); m != nil {
			t, err := time.Parse("2006-01-02T1504Z", m[1])
			return t, "assessment", err == nil
		}
		if m := digestRe.FindStringSubmatch(name); m != nil {
			t, err := time.Parse("2006-01-02", m[1])
			return t, "digest-" + m[2], err == nil
		}
		return time.Time{}, "", false
	})...)
	cands = append(cands, list(opt.Env, "inventory", &res, func(name string) (time.Time, string, bool) {
		m := snapshotRe.FindStringSubmatch(name)
		if m == nil {
			return time.Time{}, "", false
		}
		t, err := time.Parse("20060102T150405Z", m[2])
		return t, "snapshot-" + strings.ToLower(m[1]), err == nil
	})...)

	cands = append(cands, list(opt.Env, "investigations", &res, func(name string) (time.Time, string, bool) {
		m := inquiryRe.FindStringSubmatch(name)
		if m == nil {
			return time.Time{}, "", false
		}
		t, err := time.Parse("2006-01-02T1504Z", m[1])
		return t, "investigation", err == nil
	})...)
	cands = append(cands, list(opt.Env, "briefings", &res, func(name string) (time.Time, string, bool) {
		m := inquiryRe.FindStringSubmatch(name)
		if m == nil {
			return time.Time{}, "", false
		}
		t, err := time.Parse("2006-01-02T1504Z", m[1])
		return t, "briefing", err == nil
	})...)

	// The newest keepNewest distinct times of each group always stay.
	newest := map[string][]time.Time{}
	for _, c := range cands {
		newest[c.group] = append(newest[c.group], c.at)
	}
	protected := map[string]time.Time{} // group -> oldest protected time
	for g, times := range newest {
		sort.Slice(times, func(i, j int) bool { return times[i].After(times[j]) })
		distinct := times[:0:0]
		for _, t := range times {
			if len(distinct) == 0 || !distinct[len(distinct)-1].Equal(t) {
				distinct = append(distinct, t)
			}
		}
		if len(distinct) > keepNewest {
			distinct = distinct[:keepNewest]
		}
		protected[g] = distinct[len(distinct)-1]
	}

	for _, c := range cands {
		if !c.at.Before(cutoff) || !c.at.Before(protected[c.group]) {
			continue
		}
		if held(c.at) {
			res.Held++
			continue
		}
		full := filepath.Join(opt.Env, c.rel)
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if !opt.DryRun {
			if err := os.Remove(full); err != nil {
				res.Problems = append(res.Problems, err.Error())
				continue
			}
		}
		res.Removed = append(res.Removed, c.rel)
		res.BytesRemoved += fi.Size()
	}
	// What a write that was cut short left behind: whitehat writes a file
	// under a passing name and renames it, and a program stopped between the
	// two leaves that name there for good.
	for _, rel := range leftovers(opt.Env, opt.Now) {
		full := filepath.Join(opt.Env, rel)
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if !opt.DryRun {
			if err := os.Remove(full); err != nil {
				res.Problems = append(res.Problems, err.Error())
				continue
			}
		}
		res.Removed = append(res.Removed, rel)
		res.BytesRemoved += fi.Size()
	}
	sort.Strings(res.Removed)

	// The alerts file: drop old lines that are neither incidents nor held.
	var keep bytes.Buffer
	for _, l := range alerts {
		if l.ok && l.alert.Level < 2 && l.alert.At.Before(cutoff) && !held(l.alert.At) {
			res.AlertLines++
			continue
		}
		keep.Write(l.raw)
		keep.WriteByte('\n')
	}
	if res.AlertLines > 0 && !opt.DryRun {
		if err := rewriteAlerts(opt.Env, keep.Bytes(), alertBytes); err != nil {
			res.Problems = append(res.Problems, err.Error())
			res.AlertLines = 0
		}
	}
	return res
}

// list returns the files of env/dir whose names parse recognises. Only regular
// files directly in the folder are considered.
func list(env, dir string, res *Result, parse func(name string) (time.Time, string, bool)) []candidate {
	entries, err := os.ReadDir(filepath.Join(env, dir))
	if err != nil {
		if !os.IsNotExist(err) {
			res.Problems = append(res.Problems, err.Error())
		}
		return nil
	}
	var out []candidate
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if t, group, ok := parse(e.Name()); ok {
			out = append(out, candidate{rel: filepath.Join(dir, e.Name()), at: t, group: group})
		}
	}
	return out
}

type alertLine struct {
	raw   []byte
	alert watch.Alert
	ok    bool // false: not a readable alert; such lines are always kept
}

func readAlerts(env string) (lines []alertLine, size int64, problem string) {
	b, err := os.ReadFile(filepath.Join(env, watch.AlertsName))
	if os.IsNotExist(err) {
		return nil, 0, ""
	}
	if err != nil {
		return nil, 0, "the alerts file could not be read, so incidents are unknown: " + err.Error()
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		l := alertLine{raw: append([]byte(nil), sc.Bytes()...)}
		l.ok = json.Unmarshal(l.raw, &l.alert) == nil && !l.alert.At.IsZero()
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return nil, 0, "the alerts file could not be read in full, so incidents are unknown: " + err.Error()
	}
	return lines, int64(len(b)), ""
}

// rewriteAlerts replaces the alerts file, unless the watch added a line since
// it was read; in that case this run leaves it alone and the next one trims it.
func rewriteAlerts(env string, data []byte, sizeWhenRead int64) error {
	p := filepath.Join(env, watch.AlertsName)
	err := safefile.Swap(p, data, 0o640, func() bool {
		fi, err := os.Stat(p)
		return err == nil && fi.Size() == sizeWhenRead
	})
	if errors.Is(err, safefile.ErrChanged) {
		return fmt.Errorf("%s changed while it was being trimmed; left as it was", watch.AlertsName)
	}
	return err
}

// Summary is one line for people.
func (r Result) Summary(dryRun bool) string {
	if r.Suspended != "" {
		return "log trimming skipped: " + r.Suspended
	}
	verb := "removed"
	if dryRun {
		verb = "would remove"
	}
	s := fmt.Sprintf("log trimming: %s %d old files (%d KB) and %d old alert lines", verb, len(r.Removed), r.BytesRemoved/1024, r.AlertLines)
	if len(r.Incidents) > 0 {
		s += fmt.Sprintf("; %d recorded incidents, %d old files kept because of them", len(r.Incidents), r.Held)
	}
	return s
}

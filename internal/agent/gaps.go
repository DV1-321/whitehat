package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Why the live watch ran no check for a while.
//
// The watch notes every stretch in which it ran no check, and for a long time
// a round passed that on with a guess: asleep, off, or held up. A round now
// looks the cause up before it says anything. On the computer it runs on it
// reads Windows' own System log (shutdowns, starts, sleep) and the setting for
// sleep on mains power, and matches them to each stretch:
//
//   - off: the computer was shut down or restarted, and Windows closed
//     properly. Nothing is wrong, and the list does not mention it;
//   - crash: it started again without having been shut down: a power cut or a
//     crash;
//   - sleep: it went to sleep;
//   - awake: by its own log it was on and awake the whole time, so the watch
//     itself was held up. That one is whitehat's to explain.
//
// It reads; it changes nothing. The command is the constant below: nothing
// read from a host, a file or a model goes into it, and of what it answers
// only numbers and times are kept.

const gapsFile = "gaps.json"

// PowerLog is the command that reads the last two days of Windows' own record
// of shutdowns, starts and sleep, and how long the computer waits before it
// sleeps on mains power. Each line it prints is "ev <event id> <time>", then
// "ac-sleep <seconds>" (0: never), then "done".
const PowerLog = `$ErrorActionPreference = 'Continue'
$want = @{ 1 = 'Microsoft-Windows-Power-Troubleshooter'; 41 = 'Microsoft-Windows-Kernel-Power'; 42 = 'Microsoft-Windows-Kernel-Power'; 107 = 'Microsoft-Windows-Kernel-Power'; 506 = 'Microsoft-Windows-Kernel-Power'; 507 = 'Microsoft-Windows-Kernel-Power'; 1074 = 'User32'; 6005 = 'EventLog'; 6006 = 'EventLog'; 6008 = 'EventLog' }
try {
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @($want.Keys); StartTime = (Get-Date).AddDays(-2) } -ErrorAction SilentlyContinue)
  foreach ($e in $ev) { if ($want[[int]$e.Id] -eq $e.ProviderName) { 'ev ' + $e.Id + ' ' + $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
} catch { 'failed' }
try {
  $p = @(powercfg.exe /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE | Select-String -Pattern '0x[0-9a-fA-F]{8}\s*$')
  if ($p.Count -ge 2) { 'ac-sleep ' + [Convert]::ToInt64($p[$p.Count - 2].Matches[0].Value.Trim(), 16) }
} catch { }
'done'`

// PowerEvent is one line of Windows' record: the event's number and its time.
type PowerEvent struct {
	ID int
	At time.Time
}

// Power is what PowerLog answered.
type Power struct {
	Events []PowerEvent
	// ACSleep is how many seconds the computer waits before it sleeps on mains
	// power; 0 is never, -1 is not known.
	ACSleep int64
}

// ParsePower reads the answer of PowerLog. ok is false when the command did
// not run to its end or could not read the log; nothing is concluded then.
func ParsePower(out string) (p Power, ok bool) {
	p.ACSleep = -1
	failed := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 3 && f[0] == "ev":
			id, err := strconv.Atoi(f[1])
			at, terr := time.Parse(time.RFC3339, f[2])
			if err == nil && terr == nil && len(p.Events) < 5000 {
				p.Events = append(p.Events, PowerEvent{ID: id, At: at})
			}
		case len(f) == 2 && f[0] == "ac-sleep":
			if n, err := strconv.ParseInt(f[1], 10, 64); err == nil && n >= 0 {
				p.ACSleep = n
			}
		case len(f) == 1 && f[0] == "failed":
			failed = true
		case len(f) == 1 && f[0] == "done":
			ok = true
		}
	}
	return p, ok && !failed
}

// gapSlack is how far the clock of a record may lie outside the stretch the
// watch noted: the watch's last check is a little before the shutdown, and
// its first check a little after the start.
const gapSlack = 3 * time.Minute

// Explain says why the live watch ran no check from g.From to g.To: off,
// crash, sleep or awake (see the top of this file).
func Explain(g Span, p Power) string {
	in := func(e PowerEvent, from, to time.Time) bool { return !e.At.Before(from) && !e.At.After(to) }
	started, unclean, stopped, slept := false, false, false, false
	for _, e := range p.Events {
		switch e.ID {
		case 6005: // the event log started: Windows started
			started = started || in(e, g.From, g.To.Add(gapSlack))
		case 6008, 41: // written at the next start: it had not been shut down
			unclean = unclean || in(e, g.From, g.To.Add(gapSlack))
		case 1074, 6006: // a shutdown was asked for; the event log stopped
			stopped = stopped || in(e, g.From.Add(-gapSlack), g.To)
		case 42, 506: // going to sleep
			slept = slept || in(e, g.From.Add(-gapSlack), g.To)
		}
	}
	switch {
	case unclean:
		return "crash"
	case started || stopped:
		return "off"
	case slept:
		return "sleep"
	}
	return "awake"
}

// gapNotes is the file: the cause of each stretch, by the time it began, and
// what was last read about sleep.
type gapNotes struct {
	Causes map[string]gapCause `json:"causes"`
	// ACSleep is as Power.ACSleep, read at ReadAt.
	ACSleep int64     `json:"ac_sleep"`
	ReadAt  time.Time `json:"read_at,omitzero"`
}

type gapCause struct {
	To    time.Time `json:"to"`
	Cause string    `json:"cause"`
}

func loadGaps(env string) gapNotes {
	n := gapNotes{ACSleep: -1}
	b, err := os.ReadFile(filepath.Join(env, Dir, gapsFile))
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &n) != nil {
		return gapNotes{ACSleep: -1}
	}
	return n
}

var gapCauses = map[string]bool{"off": true, "crash": true, "sleep": true, "awake": true}

// FillCauses puts on each stretch the cause a round found for it, and says
// whether the computer is set never to sleep by itself on mains power.
func FillCauses(env string, gaps []Span) (sleepOff bool) {
	n := loadGaps(env)
	for i, g := range gaps {
		if c, ok := n.Causes[g.From.UTC().Format(time.RFC3339)]; ok && c.To.Equal(g.To) && gapCauses[c.Cause] {
			gaps[i].Cause = c.Cause
		}
	}
	return n.ACSleep == 0
}

// NoteCauses writes down what Windows' own record says about each stretch
// that has no cause yet, and returns those it newly explained. Notes of
// stretches that ended more than eight days ago are dropped.
func NoteCauses(env string, gaps []Span, p Power, now time.Time) ([]Span, error) {
	n := loadGaps(env)
	if n.Causes == nil {
		n.Causes = map[string]gapCause{}
	}
	for k, c := range n.Causes {
		if now.Sub(c.To) > 8*Day {
			delete(n.Causes, k)
		}
	}
	var fresh []Span
	for _, g := range gaps {
		k := g.From.UTC().Format(time.RFC3339)
		if c, ok := n.Causes[k]; ok && c.To.Equal(g.To) {
			continue
		}
		g.Cause = Explain(g, p)
		n.Causes[k] = gapCause{To: g.To.UTC(), Cause: g.Cause}
		fresh = append(fresh, g)
	}
	n.ACSleep, n.ReadAt = p.ACSleep, now.UTC()
	return fresh, writeNote(env, gapsFile, n)
}

// causeWords says a cause in whitehat's words, for the record of a round.
var causeWords = map[string]string{
	"off":   "the computer was switched off or restarted, and Windows closed properly",
	"crash": "the computer lost power or crashed: it started again without having been shut down",
	"sleep": "the computer was asleep",
	"awake": "the computer was on and awake, so the watch itself was held up",
}

// Said says one explained stretch in a line: the times and the cause.
func (g Span) Said() string {
	return g.From.UTC().Format("2006-01-02 15:04") + " to " + g.To.UTC().Format("15:04 UTC") + ": " + causeWords[g.Cause]
}

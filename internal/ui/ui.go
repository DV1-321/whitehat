// Package ui serves the overview page with buttons, for "whitehat ui".
//
// It is a convenience for the person at the keyboard, and is kept small on
// purpose:
//   - it listens on 127.0.0.1 only, while the command runs;
//   - every request must carry the session's cookie and the key in its path,
//     both made from the random token printed at start (see key.go), name
//     this server in its Host header, and, to press a button, come from this
//     page (Origin);
//   - a button runs this same whitehat program with a fixed argument list
//     compiled in below. Nothing typed into a browser reaches a command line;
//   - the search box only picks among those buttons (see find.go);
//   - the threat data is downloaded by itself while the page runs, at one of
//     a few fixed intervals the person picks (see feedsauto.go);
//   - no button collects from another host or scans one. Those stay steps
//     the person starts from a terminal. One button, "Check this computer
//     again", collects the computer the page runs on and assesses, after
//     Windows' own administrator prompt, or the password in the terminal
//     window on Linux and macOS (see recheck); a fix made from this page on
//     this computer ends the same way;
//   - one pair of buttons changes something: Emergency stop and Reconnect
//     (see internal/isolate). They act on this computer only, need the
//     charter's emergency_isolation rule, a second press, and Windows'
//     own administrator prompt. Only Windows has them;
//   - a finding can carry a Fix button (see fix.go). It too needs the
//     charter's leave and a second press, after showing what it would do;
//   - with a local model, a finding also carries an Investigate button. The
//     model then asks for lookups in the inventories already collected and
//     gives an opinion. That reads files in the environment folder and
//     nothing else;
//   - while the page runs it assesses by itself when a new inventory has
//     arrived, and with a local model it then writes a briefing (see
//     auto.go). That is the same fixed "whitehat assess" the button runs;
//   - the owner can put a sign-in in front of all of it: a passkey or a
//     passphrase (see signin.go and internal/auth). The first time the page
//     opens it asks which;
//   - a Settings page holds that sign-in and the sharing of decisions (see
//     settings.go, which lists what it does that no other page does).
package ui

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/isolate"
	"whitehat/internal/llm"
	"whitehat/internal/pool"
	"whitehat/internal/progress"
	"whitehat/internal/recheck"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/watch"
	"whitehat/internal/wording"
)

const cookieName = "whitehat_ui"

// A browser keeps cookies per name of the computer, not per port. So each
// page's cookies carry its port: a second page on this computer (another
// environment, a trial build) then does not overwrite this one's.
func (s *Server) cookie(name string) string {
	if _, port, ok := strings.Cut(s.Host, ":"); ok && port != "" {
		return name + "_" + port
	}
	return name
}

// maxOutput caps how much of a command's output is shown.
const maxOutput = 256 << 10

// Server holds what the handler needs. Run and Stop can be replaced in tests.
type Server struct {
	Env, Data string // absolute folders, fixed when the server starts
	Exe       string // this program
	Token     string
	Host      string // the listening address, e.g. 127.0.0.1:49152
	// Left is the port the page had before, when another program has it now;
	// 0: the page is where it was. The sign-in page then says so.
	Left    int
	Run     func(ctx context.Context, args []string) (string, error)
	Elevate func(args []string) error // start this program elevated; nil: the real thing
	Stop    func()
	Now     func() time.Time
	// Zone is the time the page's times are said in; nil: this computer's.
	Zone *time.Location
	// Suggest asks a local model which buttons fit a typed request; nil: the
	// search box matches by words only. Model is its name, for the page.
	Suggest func(ctx context.Context, request string, choices []llm.Choice) ([]string, error)
	Model   string
	// ModelWhere says where Model runs, in words (llm.Where): "this
	// computer", or a service on the internet.
	ModelWhere string
	// Draft has a local model pick a built-in fix for one finding (see
	// fix.go); nil: no "Suggest a fix" buttons.
	Draft func(ctx context.Context, key, local string) (*fix.Proposal, *fix.Plan, error)
	// Investigate lets a local model look into one finding through read-only
	// lookups in the collected inventories (see internal/investigate). It
	// returns the text to show and, when the model chose a built-in fix that
	// passed every check, the proposal a person may approve. nil: no
	// "Investigate" buttons.
	Investigate func(ctx context.Context, key, local string) (string, *fix.Proposal, *fix.Plan, error)
	// Second is a second local model, and Ollama where both answer. With
	// Model set, an assessment started from this page is followed by a
	// briefing (see auto.go).
	Second, Ollama string
	// Remote reaches another host over the person's SSH access, to read its
	// decoy list; nil: the real thing (remediate.SSH). A test puts its own.
	Remote func(dest string) remediate.Runner
	// DecoyList is the decoy list "Fix this" shows for the finding that asks
	// about it; "" is this computer's (decoy.ListPath).
	DecoyList string

	autoMu   sync.Mutex // guards autoNote
	autoNote string     // what the last assessment the page started by itself did

	busy sync.Mutex
	// itself says that what holds busy is the page's own work, which nobody
	// pressed a button for.
	itself atomic.Bool
	// begin is held from the look whether a fix runs to the note that one
	// has begun, so that two presses at once cannot both begin one.
	begin sync.Mutex
	open  atomic.Int64 // requests being answered
	// updateAsked is when "Update now" was pressed, in Unix seconds.
	updateAsked atomic.Int64

	propMu    sync.Mutex
	proposals map[string]*fix.Proposal // suggestions shown and not yet approved

	// PoolBundle builds what this environment would share (see settings.go);
	// nil: Settings shows the sharing switch without the list.
	PoolBundle func(id *pool.Identity) (*pool.Bundle, []pool.Kept, error)
	// TakeIn files what waits in the environment's inboxes (a cluster's
	// inventory) before the page looks for a new inventory. Nil: nothing.
	TakeIn func()
	// NotifyClient sends the test message of the Settings page; nil: the
	// real thing. Tests replace it.
	NotifyClient *http.Client

	sessMu     sync.Mutex // guards the two maps below (see signin.go)
	sessions   map[string]session
	challenges map[string]time.Time

	poolMu   sync.Mutex // guards the two fields below (see settings.go)
	poolAt   time.Time  // when the page last shared
	poolNote string

	// Async runs a fix apart from the request that started it; nil: a
	// goroutine. Tests run it at once.
	Async func(func())

	// Self reads whitehat's own scheduled tasks on this computer and returns
	// what is wrong with them, one line each (see selfcheck.go). Nil: the
	// page does not look.
	Self func(ctx context.Context) []string

	selfMu    sync.Mutex // guards selfLines
	selfLines []string

	// Updaters looks for the package managers and updaters of this computer
	// (remediate.Find) for the section "Updates" of Settings. It runs none of
	// them. Nil: the page does not look.
	Updaters func(ctx context.Context) ([]remediate.Found, error)
	// UserTask says what is wrong with the task "whitehat updates as you" for
	// this environment ("" when nothing is; see health.UserTask) and whether
	// registering it again puts that right; with register, it first registers
	// that task for the account the page runs as. Nil: the page does neither.
	UserTask func(ctx context.Context, register bool) (problem string, again bool, err error)
	// Upkeep says why whitehat on this computer cannot update itself at all
	// ("" when it can), and whether the hourly task that does it is there.
	// Nil: the page does not say (see selfupdate.go).
	Upkeep func(ctx context.Context) (cannot string, hourly bool, err error)

	updMu       sync.Mutex // guards the fields below (see updates.go and selfupdate.go)
	keepAt      time.Time
	keepCannot  string
	keepHourly  bool
	keepErr     error
	updAt       time.Time
	updFound    []remediate.Found
	updErr      error
	taskAt      time.Time
	taskProblem string
	taskAgain   bool
	taskErr     error

	feedEvery atomic.Int64 // the last interval set or read (see feedsEvery)

	feedMu   sync.Mutex // guards the two fields below (see feedsauto.go)
	feedAt   time.Time  // when the last automatic threat-data update ended
	feedNote string     // what it did, for the page
}

type action struct {
	report.Action
	args   func(s *Server) []string // nil: the button only shows text
	text   func(s *Server) string
	hidden bool // reachable only from a confirmation, not shown as a button
}

func digest(period string) action {
	return action{
		Action: report.Action{ID: period, Label: strings.ToUpper(period[:1]) + period[1:] + " report", Hint: "Write the " + period + " digest (new, resolved, still open) with a PDF."},
		args:   func(s *Server) []string { return []string{"report", "-period", period, "-env", s.Env, "-pdf"} },
	}
}

// actions is the complete list of what a button can do.
var actions = []action{
	{Action: report.Action{ID: "doctor", Label: "Run doctor", Hint: "Check whitehat's own setup: tools, threat data, collectors and how old each inventory is."},
		args: func(s *Server) []string { return []string{"doctor", "-env", s.Env, "-data", s.Data} }},
	{Action: report.Action{ID: "assess", Label: "Re-assess now", Hint: "Assess the newest inventories again and write the full report with a PDF."},
		args: func(s *Server) []string { return s.assessArgs() }},
	{Action: report.Action{ID: "brief", Label: "Brief me", Hint: "The local model looks into the findings you have not been briefed on yet, a few at a time, and the Dashboard shows what it made of them. Changes nothing; can take a few minutes. This also runs after every assessment started from this page."},
		args: func(s *Server) []string { return s.briefArgs() }},
	{Action: report.Action{ID: "feeds-status", Label: "Threat data status", Hint: "Show when each source was last fetched. The data is updated by itself while this page runs."},
		args: func(s *Server) []string { return []string{"feeds", "status", "-data", s.Data} }},
	digest("daily"), digest("weekly"), digest("monthly"),
	{Action: report.Action{ID: "changes", Label: "What changed", Hint: "What differs between each host's two newest inventories."},
		args: func(s *Server) []string { return []string{"changes", "-env", s.Env, "-last", "1"} }},
	{Action: report.Action{ID: "hunt", Label: "Look back", Hint: "Go through every kept inventory and live-watch alert for small signs that add up over days: a new account one day, a weaker protection the next. Changes nothing."},
		args: func(s *Server) []string { return []string{"hunt", "-env", s.Env} }},
	{Action: report.Action{ID: "decoy-status", Label: "Decoy files", Hint: "Are the decoy files planted on this computer still as they were? A changed or deleted decoy means something went through that folder. Changes nothing."},
		args: func(s *Server) []string { return []string{"decoy", "status"} }},
	{Action: report.Action{ID: "charter", Label: "Check charter", Hint: "Read your rules file (CHARTER.md), say whether anything in it is wrong, and list your computers. Changes nothing."},
		args: func(s *Server) []string { return []string{"charter", "-env", s.Env} }},
	{Action: report.Action{ID: "trim", Label: "Trim logs", Hint: "Remove dated reports, snapshots and alerts older than 30 days (or the number of days your rules file sets). Anything near a recorded incident is kept. This also runs after every assessment."},
		args: func(s *Server) []string { return []string{"trim", "-env", s.Env} }},
	{Action: report.Action{ID: "collect-help", Label: "How to collect", Hint: "How to read a computer other than this one: the commands to run there."},
		text: func(s *Server) string {
			return "Collection is started by you: it needs administrator rights on each host, and you decide when it runs.\n" +
				"For the computer this page runs on, the button \"Check this computer again\" does it and assesses. For every other host:\n\n" +
				"On each host, in a window opened as administrator (root on Linux):\n    whitehat collect\n\n" +
				"Copy the file it writes to:\n    " + filepath.Join(s.Env, "inventory") + "\n\n" +
				"If this environment has a collection script (one that collects from all your hosts in one go), run that instead from a PowerShell window opened as administrator.\n\n" +
				"Then press \"Re-assess now\"."
		}},
	{Action: report.Action{ID: "recheck", Label: "Check this computer again", Hint: "After you fixed something here: read this computer again and assess, so the findings show how it stands now. Read-only; Windows asks for administrator approval; takes a few minutes."}},
	{Action: report.Action{ID: "protect-check", Label: "Check protections", Hint: "Check this computer's baseline protections (firewall, antivirus, UAC, SMBv1, Guest, this folder's permissions). Changes nothing."},
		args: func(s *Server) []string { return []string{"remediate", "-env", s.Env} }},
	{Action: report.Action{ID: "protect-fix", Label: "Fix protections", Hint: "Switch back on whatever that check found wrong. Asks you to confirm first. Where whitehat may only report, pressing it says how to change that."}},
	{Action: confirmFix, hidden: true},
	{Action: report.Action{ID: "watch-status", Label: "Live watch status", Hint: "Is the live watch running on this computer, what did its last check see, and its recent alerts."},
		args: func(s *Server) []string { return []string{"watch", "-status", "-env", s.Env} }},
	{Action: confirmAnswers},
	{Action: report.Action{ID: "selfcheck", Label: "Self-check", Hint: "Compare the program's own files with the published release, and check that only administrators can change its folder."},
		args: func(s *Server) []string { return []string{"selfcheck", "-env", s.Env} }},
	{Action: report.Action{ID: "self-repair", Label: "Self-repair", Hint: "When its own files differ from the published release: fetch that release's setup program, check it against the list its owner signed, and install it again. Windows asks for administrator approval."}},
	{Action: report.Action{ID: "start-with", Label: "Start with this computer", Hint: "Have whitehat start by itself from the moment this computer is switched on, before anyone signs in, and go on looking after it every hour. Press it again when a task of whitehat is gone or does not work. Windows asks for administrator approval once. What it may do by itself is what your charter says."}},
	{Action: report.Action{ID: "update-now", Label: "Update now", Hint: "Install the newest release, if there is one and its owner signed it, and try it out. If it does not work here, this version is put back. Windows asks for administrator approval; takes a few minutes."}},
	{Action: report.Action{ID: "emergency", Label: "Emergency stop", Hint: "Cut this computer off the network at once. Asks you to confirm first. It has to be allowed beforehand; pressing it says how."}},
	{Action: report.Action{ID: "reconnect", Label: "Reconnect", Hint: "Undo an emergency stop: enable the network adapters it disabled."}},
	{Action: report.Action{ID: "stop", Label: "Stop this page", Hint: "Shut the local server down. The saved overview file stays."}},
	{Action: confirmStop, hidden: true},
}

// confirmAnswers keeps the answers "I expect this" that wait: one Windows
// prompt for all of them (see internal/decide).
var confirmAnswers = report.Action{ID: "confirm-answers", Label: "Confirm my answers",
	Hint: "Your answers \"I expect this\" count once you confirm them. Windows asks for administrator approval once for all that wait; a window lists them and you type YES."}

// confirmStop is the second press that an emergency stop needs.
var confirmStop = report.Action{ID: "emergency-confirm", Label: "Yes, cut this computer off the network now",
	Hint: "Windows will ask for administrator approval. Programs already running here keep running; only the network is cut. Reconnect undoes it."}

// confirmFix is the second press that fixing protections needs.
var confirmFix = report.Action{ID: "protect-fix-confirm", Label: "Yes, fix this computer's protections now",
	Hint: "Windows will ask for administrator approval. Only the fixed list of protections is touched, and every change is logged in this environment folder."}

// protect handles the two presses of "Fix protections". The settings are
// only changed by the elevated "whitehat remediate -apply" it starts, which
// checks the charter again itself.
func (s *Server) protect(id string, res *report.ActionResult) {
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	switch {
	case err != nil:
		res.Output, res.Failed = sentence(err.Error()), true
	case c.Rules.AutoActions == "none":
		res.Failed = true
		res.Output = "whitehat may only report on this computer, so nothing was changed.\n\n" +
			"\"Check protections\" shows what is wrong and the findings say how to fix each by hand.\n\n" +
			"To let whitehat fix them when you ask: Settings, \"What whitehat does alone\", choose \"Fix what I press Fix this on\" and press Save."
	case id == "protect-fix":
		res.Output = "This switches protections back on, on THIS computer only: Windows Firewall, Microsoft Defender (if it is your antivirus), User Account Control, and it switches off SMBv1 and the Guest account.\n" +
			"It does not delete, uninstall or stop anything, and it leaves what is already right alone. Run \"Check protections\" first to see what would change.\n" +
			"Nothing has been done yet."
		res.Confirm = inWords(confirmFix)
	default:
		if err := s.elevate([]string{"remediate", "-apply", "-yes", "-env", s.Env, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return
		}
		res.Output = wording.In("Approve the Windows prompt. A window will show what was fixed. whitehat then reads this computer again and assesses, which takes a few minutes;\n") +
			"this page loads again by itself until that is done, and the findings then show how the computer stands now."
		res.Reload = recheckReload
	}
}

// recheck starts "whitehat recheck" elevated: this computer is collected
// again and assessed. It reads only the computer the page runs on; another
// Windows host with an ssh value is read by "Read <host> again now" (fix.go),
// over the owner's own SSH access.
func (s *Server) recheck(res *report.ActionResult) {
	host := s.localHost()
	if host == "" {
		res.Refused = true
		res.Output = "This computer is not one of the hosts in the charter, so there is nothing of its own to read again.\n\n" +
			"Collect from the host you fixed as you usually do, then press \"Re-assess now\"."
		return
	}
	if st, ok := recheck.Load(s.Env); ok && st.Running(s.now()) {
		res.Output = st.Text()
		res.Reload = recheckReload
		return
	}
	if err := s.elevate([]string{"recheck", "-env", s.Env, "-data", s.Data, "-pause"}); err != nil {
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	res.Output = wording.In("Approve the Windows prompt. A window shows the reading of ") + host + " and the assessment; that takes a few minutes.\n" +
		"This page loads again by itself until it is done. A finding you fixed then leaves the list and the score; one that is still there stays."
	res.Reload = recheckReload
}

// recheckReload is how often, in seconds, the page loads again while this
// computer is being read again.
const recheckReload = 15

// inWords is a button in the words of this system.
func inWords(a report.Action) *report.Action {
	a.Hint = wording.In(a.Hint)
	return &a
}

// Actions lists the buttons, in page order.
func Actions() []report.Action {
	var out []report.Action
	for _, a := range actions {
		if !a.hidden {
			out = append(out, *inWords(a.Action))
		}
	}
	return out
}

// manual says what to do by hand where whitehat cannot cut this computer off;
// a test puts another here.
var manual = isolate.Manual

// emergency handles the three break-glass presses. The network is only cut
// by the elevated "whitehat isolate" it starts, which checks the charter
// again itself.
func (s *Server) emergency(id string, res *report.ActionResult) {
	st := isolate.Load(s.Env)
	if id == "reconnect" {
		if !st.Active && len(st.Missing) == 0 {
			res.Output = "No emergency stop by whitehat is recorded, so there is nothing to undo."
			return
		}
		if err := s.elevate([]string{"isolate", "-undo", "-env", s.Env, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return
		}
		res.Output = wording.In("Approve the Windows prompt. A window will show the result; then reload this page.")
		return
	}
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	switch {
	case err != nil:
		res.Output, res.Failed = sentence(err.Error()), true
	case !c.Rules.IsolationAllowed():
		res.Failed = true
		res.Output = "Emergency stop is switched off for this environment, so nothing was done.\n\n" +
			"To cut this computer off the network right now, pull the network cable or switch Wi-Fi off.\n\n" +
			"The button works once you allow it. That is a line only you can write, so that nothing else can switch it on: open the file CHARTER.md in whitehat's folder and add this row to its Rules table:\n    | emergency_isolation | allowed |"
	case manual() != nil:
		res.Failed = true
		res.Output = "Nothing was done: " + manual().Error() + ".\n\nPulling the network cable or switching Wi-Fi off does the same."
	case id == "emergency":
		if st.Active {
			// The record can be out of date (an adapter was switched on by
			// hand), so it does not refuse the stop. The command does, when
			// nothing is switched on.
			res.Output = "whitehat's record says this computer was cut off at " + st.At.UTC().Format("2006-01-02 15:04 UTC") + ". To undo that, use Reconnect. If its network is on again, go on here to cut it off again.\n\n"
		}
		res.Output += "This disables the network adapters of THIS computer. It stops an intruder working over the network and stops data leaving.\n" +
			"It does not remove anything already running here, and it also cuts remote access (SSH, Tailscale) to this computer.\n" +
			"Nothing has been done yet."
		res.Confirm = inWords(confirmStop)
	default: // emergency-confirm
		if err := s.elevate([]string{"isolate", "-yes", "-env", s.Env, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return
		}
		res.Output = wording.In("Approve the Windows prompt. A window will show the result; then reload this page.")
	}
}

var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.(md|pdf)$`)

const policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Idle reports whether nothing is under way on this page, so that the program
// behind it can be replaced: no request, no command and no fix.
func (s *Server) Idle() bool { return s.atRest(false) }

// Unasked is Idle for a page that ends for good: what it does by itself, such
// as fetching the threat data, does not count, because the next page does it
// again.
func (s *Server) Unasked() bool { return s.atRest(true) }

func (s *Server) atRest(butItself bool) bool {
	if s.open.Load() > 0 {
		return false
	}
	if s.busy.TryLock() {
		s.busy.Unlock()
	} else if !butItself || !s.itself.Load() {
		return false
	}
	_, fixing := s.fixRunning()
	return !fixing
}

// How the page waits for an update that was started from it. Once the new
// version is installed it takes this page over at the same address, and the
// next load shows it; it knows nothing of the press, so the loading ends.
const (
	updateReload = 15 // seconds
	updateWait   = 10 * time.Minute
)

// idleReload is how long, in seconds, an overview that nobody touches stays
// as it is. After that it is loaded again, so a page left open shows what was
// found since, and the version that an update put behind it.
const idleReload = 30 * 60

// updating reports whether "Update now" was pressed a short while ago.
func (s *Server) updating() bool {
	at := s.updateAsked.Load()
	return at != 0 && s.now().Sub(time.Unix(at, 0)) < updateWait
}

// Handler returns the whole site.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.open.Add(1)
		defer s.open.Add(-1)
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		// Not "no-referrer": with that, browsers send "Origin: null" on a form
		// post and the Origin check below would refuse the page's own buttons.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		// A page on another site can make a browser send requests here. The
		// Host check stops DNS rebinding; the cookie and Origin checks stop
		// the rest.
		if r.Host != s.Host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); r.Method == http.MethodGet && r.URL.Path == "/" && t != "" {
			if !same(t, s.Token) {
				http.Error(w, "wrong token", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: s.cookie(cookieName), Value: s.pass(), Path: s.pre() + "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, s.pre()+"/", http.StatusSeeOther)
			return
		}
		// The key in the path and the cookie are both needed (see key.go).
		rest, ok := s.unkey(r.URL.Path)
		if c, err := r.Cookie(s.cookie(cookieName)); !ok || err != nil || !same(c.Value, s.pass()) {
			http.Error(w, "Open the address that \"whitehat ui\" printed; it carries the token for this session.", http.StatusForbidden)
			return
		}
		r.URL.Path = rest
		k := &keyed{ResponseWriter: w, pre: s.pre(), dev: s.dev(r)}
		defer k.done()
		w = k
		// Nothing is changed by a request that did not come from this page.
		if r.Method != http.MethodGet && r.Header.Get("Origin") != s.origin() {
			http.Error(w, "this request did not come from the whitehat page", http.StatusForbidden)
			return
		}
		if s.gate(w, r) {
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			s.page(w, nil, nil)
		case r.Method == http.MethodGet && r.URL.Path == "/history":
			var b bytes.Buffer
			hist := report.History(s.Env, s.now())
			hist.Dev = s.dev(r)
			if err := report.WriteHistory(&b, hist); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(report.LocalTimes(b.Bytes(), s.Zone))
		case r.Method == http.MethodGet && fileRe.MatchString(strings.TrimPrefix(r.URL.Path, "/")):
			s.file(w, strings.TrimPrefix(r.URL.Path, "/"))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/run/"):
			if r.Header.Get("Origin") != "http://"+s.Host {
				http.Error(w, "this request did not come from the whitehat page", http.StatusForbidden)
				return
			}
			s.run(w, r, strings.TrimPrefix(r.URL.Path, "/run/"))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/view/"):
			if r.Header.Get("Origin") != "http://"+s.Host {
				http.Error(w, "this request did not come from the whitehat page", http.StatusForbidden)
				return
			}
			s.setView(w, r, strings.TrimPrefix(r.URL.Path, "/view/"))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/feeds-every/"):
			if r.Header.Get("Origin") != "http://"+s.Host {
				http.Error(w, "this request did not come from the whitehat page", http.StatusForbidden)
				return
			}
			s.page(w, s.feedsEveryPress(strings.TrimPrefix(r.URL.Path, "/feeds-every/")), nil)
		case r.Method == http.MethodPost && r.URL.Path == "/find":
			if r.Header.Get("Origin") != "http://"+s.Host {
				http.Error(w, "this request did not come from the whitehat page", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "that was too long", http.StatusBadRequest)
				return
			}
			s.page(w, nil, s.find(r.Context(), r.PostFormValue("q")))
		default:
			http.NotFound(w, r)
		}
	})
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// viewCookie keeps the owner's choice between the plain page and developer
// mode, which also shows the technical detail. It only changes what the page
// shows: every button is on both, and nothing is allowed or refused by it.
const viewCookie = "whitehat_view"

// dev reports whether this browser asked for developer mode.
func (s *Server) dev(r *http.Request) bool {
	c, err := r.Cookie(s.cookie(viewCookie))
	return err == nil && c.Value == "dev"
}

// setView keeps the choice for a year and shows the overview again.
func (s *Server) setView(w http.ResponseWriter, r *http.Request, view string) {
	c := &http.Cookie{Name: s.cookie(viewCookie), Value: "dev", Path: s.pre() + "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 60 * 60}
	switch view {
	case "dev":
	case "simple":
		c.Value, c.MaxAge = "", -1
	default:
		http.NotFound(w, r)
		return
	}
	http.SetCookie(w, c)
	// The switch shows the page it was pressed on again. On the overview the
	// browser keeps the place in the page by itself: the address the press
	// was sent to carries it (see liveScript).
	to := "/"
	if from := r.PostFormValue("from"); from == "history" || from == "settings" {
		to += from
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// canUpdate reports whether "Update now" can do something here: on Linux and
// macOS whitehat replaces only the copy that "whitehat install" put in its
// place.
func canUpdate(exe string) bool {
	return wording.OS == "windows" || exe != "" && exe == health.Installed()
}

// noticeButton is the button a standing message names, put beside the
// message: it used to say "Press Confirm my answers" and leave the owner to
// find that button among the tools.
func noticeButton(id string) *report.Action {
	for _, a := range actions {
		if a.ID == id {
			act := a.Action
			return &act
		}
	}
	return nil
}

func (s *Server) page(w http.ResponseWriter, res *report.ActionResult, search *report.Search) {
	live := &report.Live{Actions: Actions(), Result: res, Search: search, Feeds: s.feedsView(), CanFix: true, CanDraft: s.Draft != nil, CanInvestigate: s.Investigate != nil, Auto: s.autoText()}
	if k, ok := w.(*keyed); ok {
		live.Dev = k.dev
	}
	live.Update, live.UpdateURL, _ = feeds.NewStore(s.Data).NewerRelease(report.Version)
	live.CanUpdate = live.Update != "" && canUpdate(s.Exe)
	live.Self, live.SelfFix = s.selfView(), health.Fix
	live.SelfWeak, live.SelfRisk = health.Weak(live.Self), health.Escalates(live.Self)
	if st := isolate.Load(s.Env); st.Active {
		live.Notice = "This computer was cut off the network by an emergency stop at " + st.At.UTC().Format("2006-01-02 15:04 UTC") + ". Press Reconnect when it is safe."
		live.NoticeAct = noticeButton("reconnect")
	} else if a := watch.Alerts(s.Env, 1); len(a) == 1 && a[0].Level == 2 && s.now().Sub(a[0].At) < 24*time.Hour {
		live.Notice = "The live watch saw two or more signs of an attack on " + a[0].Host + " at " + a[0].At.UTC().Format("2006-01-02 15:04 UTC") + ". Press Live watch status to read them."
		live.NoticeAct = noticeButton("watch-status")
	} else if n := len(decide.Waiting(s.Env)); n > 0 {
		live.Notice = fmt.Sprintf(wording.In("%d of your answers \"I expect this\" wait for your confirmation, and count only after it. Press Confirm my answers: Windows asks once for all of them."), n)
		live.NoticeAct = noticeButton(confirmAnswers.ID)
	}
	if s.updating() && res == nil && search == nil {
		live.Reload = updateReload
		if live.Notice == "" {
			live.Notice = "An update was started from this page. Once it is done, this page goes on with the new version by itself."
		}
	}
	n, fixing := progress.Load(s.Env)
	fixing = fixing && n.Shows(s.now())
	if fixing {
		// The bar says how the fix went, the reading of the host included.
		live.Progress = progressView(n, s.now())
		if n.Running(s.now()) && res == nil && search == nil {
			live.Reload = progressReload(n)
		}
	}
	if st, ok := recheck.Load(s.Env); ok && !fixing && (st.Running(s.now()) || st.Recent(s.now())) {
		live.Checked, live.CheckedTone, live.CheckedLines = st.Text(), st.Tone(), st.Lines()
		// A result on the page is being read, and may carry a second button:
		// it is not replaced by a reload.
		if st.Running(s.now()) && res == nil && search == nil {
			live.Reload = recheckReload
		}
	}
	live.Stamp, live.Quiet = s.stamp(), res != nil || search != nil
	b, err := report.DashboardHTML(s.Env, s.now(), live)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", livePolicy)
	if live.Reload > 0 || res != nil && res.Reload > 0 {
		// A browser follows only the first refresh it is given, and a header
		// comes before the page: the sign-in's half-hour header (see gate)
		// would leave a running fix's bar standing until a reload by hand.
		// Once the short reloads stop, the page carries the header again.
		w.Header().Del("Refresh")
	}
	if res == nil && search == nil && live.Reload == 0 && w.Header().Get("Refresh") == "" { // see also gate
		w.Header().Set("Refresh", strconv.Itoa(idleReload)+";url=/")
	}
	w.Write(report.LocalTimes(b, s.Zone))
}

// file serves one report from the environment's reports folder. The name has
// already been matched against fileRe, so it cannot leave the folder; the
// check here says so again where the file is opened.
func (s *Server) file(w http.ResponseWriter, name string) {
	if name != filepath.Base(name) || strings.Contains(name, "..") || strings.ContainsAny(name, `/\:`) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	b, err := os.ReadFile(filepath.Join(s.Env, "reports", name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if strings.HasSuffix(name, ".pdf") {
		w.Header().Set("Content-Type", "application/pdf")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8") // Markdown is shown as text, never rendered
	}
	w.Write(b)
}

func (s *Server) run(w http.ResponseWriter, r *http.Request, id string) {
	if strings.Contains(id, "/") {
		res := &report.ActionResult{}
		ok := false
		if strings.HasPrefix(id, "decide/") || strings.HasPrefix(id, "case/") {
			// The presses that carry words: the person's own note.
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "that was too long", http.StatusBadRequest)
				return
			}
			if strings.HasPrefix(id, "case/") {
				ok = s.casePress(strings.TrimPrefix(id, "case/"), r.PostFormValue("note"), res)
			} else {
				ok = s.decidePress(strings.TrimPrefix(id, "decide/"), r.PostFormValue("note"), res)
			}
		} else {
			ok = s.fixPress(r.Context(), id, res)
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		if res.Redirect {
			// The fix runs; the page shows its progress. A reload then asks
			// for the page, not for the fix again.
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if len(res.Output) > maxOutput {
			res.Output = res.Output[:maxOutput] + "\n... (output cut here)"
		}
		s.page(w, res, nil)
		return
	}
	if id == "progress-close" {
		s.closeProgress(w, r)
		return
	}
	var a *action
	for i := range actions {
		if actions[i].ID == id {
			a = &actions[i]
		}
	}
	if a == nil {
		http.NotFound(w, r)
		return
	}
	res := &report.ActionResult{Title: a.Label}
	switch {
	case id == "stop":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "whitehat ui has stopped. You can close this tab.")
		if s.Stop != nil {
			go s.Stop()
		}
		return
	case id == "protect-fix" || id == "protect-fix-confirm":
		s.protect(id, res)
	case id == "recheck":
		s.recheck(res)
	case id == "emergency" || id == "emergency-confirm" || id == "reconnect":
		s.emergency(id, res)
	case id == "self-repair":
		if err := s.elevate([]string{"selfcheck", "-repair", "-env", s.Env, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
		} else {
			res.Output = wording.In("Approve the Windows prompt. A window shows what was compared and, when a file differs, puts the published files back.")
		}
	case id == "start-with":
		if err := s.startWith(); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
		} else {
			res.Output = wording.In("Approve the Windows prompt. A window shows what is registered and whether the live watch runs; it takes up to a minute. To undo it later, in PowerShell: whitehat tasks -remove")
		}
	case id == "update-now":
		if err := s.elevate([]string{"update", "-apply", "-env", s.Env, "-data", s.Data, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
		} else {
			s.updateAsked.Store(s.now().Unix())
			res.Output = wording.In("Approve the Windows prompt. A window shows each step. When the update went well, this page goes on with the new version by itself, about half a minute later. If it does not, close the window of whitehat and open it again from the Start menu.")
			res.Reload = updateReload
		}
	case id == "confirm-answers":
		n := len(decide.Waiting(s.Env))
		if n == 0 {
			res.Output = "No answer waits for your confirmation."
		} else if err := s.elevate([]string{"decisions", "-confirm", "-env", s.Env, "-pause"}); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
		} else {
			res.Output = fmt.Sprintf(wording.In("Approve the Windows prompt. A window lists what waits (%s); type YES there if it is all yours, then reload this page."), wording.Count(n, "answer", "answers"))
		}
	case a.args == nil:
		res.Output = a.text(s)
	case id == "brief" && s.Model == "":
		res.Refused = true
		res.Output = "A briefing needs a local model, and this page was started without one.\n\nStart it with a model:\n    whitehat ui -env <folder> -model <name>"
	case !s.busy.TryLock():
		res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
	default:
		defer s.busy.Unlock()
		// Not ended because the tab was closed or another link was pressed: an
		// assessment cut off half-way leaves nothing to show.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
		defer cancel()
		out, err := s.exec(ctx, a.args(s))
		if len(out) > maxOutput {
			out = out[:maxOutput] + "\n... (output cut here)"
		}
		res.Output = out
		// A command that only looks ends with code 3 when it worked and
		// found something that is not well (doctor, tasks). What it printed
		// says so; the command itself did not fail.
		var ended *exec.ExitError
		if errors.As(err, &ended) && ended.ExitCode() == 3 {
			err = nil
		}
		if err != nil {
			res.Failed = true
			res.Output += "\n" + err.Error()
		}
		if strings.TrimSpace(res.Output) == "" {
			res.Output = "Done."
		}
	}
	s.page(w, res, nil)
}

func (s *Server) exec(ctx context.Context, args []string) (string, error) {
	if s.Run != nil {
		return s.Run(ctx, args)
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, s.Exe, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

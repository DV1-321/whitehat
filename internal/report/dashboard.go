package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"regexp"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
	"whitehat/internal/pool"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// DashboardName is the one-page overview kept in an environment's reports folder.
const DashboardName = "dashboard.html"

// staleDays is how old the newest assessment may be before the page says so.
const staleDays = 7

// trendRuns is how many assessments the trend chart shows.
const trendRuns = 14

// ErrNoAssessment is why WriteDashboard wrote nothing in an environment that
// has not been assessed yet: there is nothing for the overview to show, which
// is not a failure (the round's list already asks for the first inventory).
var ErrNoAssessment = errors.New("no assessment found")

// WriteDashboard writes reports/dashboard.html: one page that says how the
// environment is doing, what to do first and how each host stands. It is a
// plain file to open in a browser. It contains no script and loads nothing
// from the network (its content policy forbids both), so it needs no server
// and no listening port. Like the digest, it reads only the findings files of
// earlier assessments.
func WriteDashboard(env string, now time.Time) (string, error) {
	page, err := DashboardHTML(env, now, nil)
	if err != nil {
		return "", err
	}
	p := filepath.Join(env, "reports", DashboardName)
	return p, writeFile(p, string(page))
}

// Action is a button on the live page ("whitehat ui").
type Action struct {
	ID, Label, Hint string
}

// ActionResult is what the last pressed button produced.
type ActionResult struct {
	Title, Output string
	Failed        bool
	// Refused: nothing was tried, because a rule or a missing piece stands in
	// the way. The page then says so instead of "did not finish cleanly".
	Refused bool
	Confirm *Action // a second button the person must press to go ahead
	// Reload: the page asks the browser to load the overview again after this
	// many seconds, for work that finishes in another window. 0: no reload.
	Reload int
	// Redirect: the press started work in the background; the server sends
	// the browser to the overview, which shows its progress.
	Redirect bool
}

// Progress is the bar of a fix under way, or how it ended, in words.
type Progress struct {
	Head, Title string // what is happening, and the problem being fixed
	Line, Doing string // the step, and what happens now
	Act         string // what the person has to do now
	Since       string
	Result      string // how it ended
	Log         string // the details, shown on request
	Percent     int
	Class       string // good, warn, bad or note
	Running     bool
	CanClose    bool
}

// Live turns the overview into the page "whitehat ui" serves: the same
// content, plus buttons that post back to the local server, and one script
// of its own (/live.js) that keeps the bar of a running fix moving.
type Live struct {
	Actions []Action
	Result  *ActionResult
	Notice  string // a standing message, e.g. that this computer is isolated
	// NoticeAct is the button that message asks the owner to press, shown
	// with it.
	NoticeAct *Action
	// Stamp names what the page shows that can change behind its back (a fix
	// starting or ending, a new assessment). The page's script asks for it
	// again and loads the page anew when it differs. Quiet: this page is the
	// answer to a press and is being read, so the script leaves it standing.
	Stamp string
	Quiet bool
	// Self is what is wrong with whitehat's own scheduled tasks on this
	// computer, one line each, read by the page itself; SelfFix is what puts
	// them right. What should run by itself here does not while this stands.
	Self    []string
	SelfFix string
	// SelfWeak: every line is about a task that runs and should only be
	// registered again (health.Weak); SelfRisk: one of them could be used to
	// gain administrator rights (health.Escalates).
	SelfWeak, SelfRisk bool
	// Checked says that whitehat is reading this computer again, or what that
	// found (internal/recheck). Reload: load the overview again after this
	// many seconds, while such a check runs and no result is being read.
	Checked string
	Reload  int
	// CheckedTone colours that note: "bad" (it did not finish, or found
	// something new), "good" (something went away, nothing is new), or ""
	// (nothing changed). CheckedLines are the findings still there, each with
	// why, when whitehat can say.
	CheckedTone  string
	CheckedLines []string
	// Progress is the bar of a fix started from the page.
	Progress *Progress
	Search   *Search
	Feeds    *FeedsAuto
	// CanFix puts a Fix button on findings that name a built-in fix; CanDraft
	// puts a "Suggest a fix" button on the others (a local model is set up).
	CanFix, CanDraft bool
	// CanInvestigate puts an Investigate button on every finding: a local
	// model looks into it through read-only lookups.
	CanInvestigate bool
	// Auto says what the page does by itself about assessments, in words.
	Auto string
	// Update is set when a newer whitehat was published: its version and the
	// address of its page. CanUpdate puts a button beside it that installs it
	// (whitehat update -apply, which checks its owner's signature).
	Update, UpdateURL string
	CanUpdate         bool
	// Dev is the owner's choice of view: true shows the technical detail as
	// well (developer mode), false the plain page.
	Dev bool
}

// ActionGroup is one collapsible set of buttons on the Tools page.
type ActionGroup struct {
	Name    string
	Actions []Action
	// Parts are the same buttons as the group's panel shows them: a long
	// group under a few headings, a short one as one part without a name.
	Parts []ActionPart
}

// ActionPart is the buttons under one heading inside a group's panel.
type ActionPart struct {
	Name    string
	Actions []Action
}

// actionPart says under which heading a button stands in its group's panel.
// Only the long groups have headings; a button not named here comes last,
// under "More".
var actionPart = map[string]string{
	"assess": "Assess and look back", "brief": "Assess and look back", "changes": "Assess and look back", "hunt": "Assess and look back",
	"doctor": "Check whitehat's setup", "selfcheck": "Check whitehat's setup", "charter": "Check whitehat's setup", "feeds-status": "Check whitehat's setup", "collect-help": "Check whitehat's setup",
	"recheck": "Check this computer", "protect-check": "Check this computer", "watch-status": "Check this computer", "decoy-status": "Check this computer",
	"protect-fix": "Put this computer right", "confirm-answers": "Put this computer right",
	"self-repair": "whitehat itself", "start-with": "whitehat itself", "update-now": "whitehat itself",
}

var partOrder = []string{"Assess and look back", "Check whitehat's setup", "Check this computer", "Put this computer right", "whitehat itself", "More"}

// longGroup is how many buttons a panel holds before it gets headings.
const longGroup = 5

// parts sorts a group's buttons under their headings, keeping their order
// within each.
func parts(actions []Action) []ActionPart {
	if len(actions) <= longGroup {
		return []ActionPart{{Actions: actions}}
	}
	by := map[string][]Action{}
	for _, a := range actions {
		p := actionPart[a.ID]
		if p == "" {
			p = "More"
		}
		by[p] = append(by[p], a)
	}
	if len(by) == 1 {
		return []ActionPart{{Actions: actions}}
	}
	var out []ActionPart
	for _, name := range partOrder {
		if len(by[name]) > 0 {
			out = append(out, ActionPart{Name: name, Actions: by[name]})
		}
	}
	return out
}

// actionGroup says which set each button belongs to; a button it does not
// name lands in "Other".
var actionGroup = map[string]string{
	"doctor": "Check and assess", "assess": "Check and assess", "feeds-status": "Check and assess", "changes": "Check and assess",
	"hunt": "Check and assess", "charter": "Check and assess", "collect-help": "Check and assess", "brief": "Check and assess",
	"daily": "Reports", "weekly": "Reports", "monthly": "Reports",
	"recheck": "This computer", "protect-check": "This computer", "protect-fix": "This computer", "watch-status": "This computer", "decoy-status": "This computer",
	"emergency": "Emergency", "reconnect": "Emergency", "confirm-answers": "This computer", "self-repair": "This computer", "start-with": "This computer", "update-now": "This computer", "selfcheck": "Check and assess",
	"trim": "Housekeeping", "stop": "Housekeeping",
}

var groupOrder = []string{"Check and assess", "Reports", "This computer", "Emergency", "Housekeeping", "Other"}

// Groups sorts the buttons into their sets, keeping their order within each.
func (l *Live) Groups() []ActionGroup {
	by := map[string][]Action{}
	for _, a := range l.Actions {
		g := actionGroup[a.ID]
		if g == "" {
			g = "Other"
		}
		by[g] = append(by[g], a)
	}
	var out []ActionGroup
	for _, name := range groupOrder {
		if len(by[name]) > 0 {
			out = append(out, ActionGroup{Name: name, Actions: by[name], Parts: parts(by[name])})
		}
	}
	return out
}

// FeedsAuto describes the automatic threat-data updates of the live page.
type FeedsAuto struct {
	Every   string // the current interval in words, e.g. "5 minutes"
	Last    string // what the last update did; empty before the first one
	Choices []FeedsChoice
}

// FeedsChoice is one interval the person can pick.
type FeedsChoice struct {
	Minutes int
	Label   string
	Current bool
}

// Search is the answer to something typed into the live page's search box:
// some of the page's own buttons.
type Search struct {
	Query   string
	Matches []Action
	By      string // how the matches were chosen
}

// DashboardHTML renders the overview. With live set it adds the buttons, and
// an environment that has no assessment yet still gets a page to start from.
func DashboardHTML(env string, now time.Time, live *Live) ([]byte, error) {
	return dashboardHTML(env, now, live, nil)
}

// Remote turns the overview into the page "whitehat view" serves when the
// charter lets it take answers: the page without buttons, plus a yes and a no
// under each question whitehat asks. Token gives the value a question's two
// buttons carry; the finding's key is never in the page's form.
type Remote struct {
	Token func(key string, evidence []string) string
	// Fix, when set, gives the value of a finding's Fix this on that page, or
	// "" when its fix cannot be started from there (remote_answers: fixes).
	Fix func(f assess.Finding) string
}

// DashboardRemote renders the overview for another device of the owner.
func DashboardRemote(env string, now time.Time, remote *Remote) ([]byte, error) {
	return dashboardHTML(env, now, nil, remote)
}

func dashboardHTML(env string, now time.Time, live *Live, remote *Remote) ([]byte, error) {
	runs, unread := loadRuns(env, now)
	var v dashView
	switch {
	case len(runs) > 0:
		settle(env, &runs[len(runs)-1])
		decided, _ := decide.Load(env)
		quiet(env, &runs[len(runs)-1], decided)
		await(env, &runs[len(runs)-1], now)
		v = dashboardView(runs, unread, now, decided)
		v.markAsOf(hostsAsOf(env, now))
		v.markUnread(env, now)
		v.Brief = briefView(env, runs[len(runs)-1].At)
		latest := runs[len(runs)-1]
		open := latest.stillOpen()
		qs, more := brief.Questions(open, decided, brief.Load(env), brief.MaxQuestions)
		var peers []*pool.Bundle
		var words []string
		if c, err := charter.Load(filepath.Join(env, "CHARTER.md")); err == nil && c.Rules.ShareDecisions == "pool" {
			peers, words = pool.Peers(env), pool.Words(c)
		}
		for _, q := range qs {
			dq := dashQuestion{Question: q, Class: sevClass(q.Severity), Peers: pool.SaidText(peers, pool.KindOf(q.Key, q.Host, words))}
			if remote != nil && remote.Token != nil {
				dq.Token = remote.Token(q.Key, q.Evidence)
			}
			v.Questions = append(v.Questions, dq)
		}
		if len(peers) > 0 {
			// The same line on every open finding, not only on the questions.
			said := map[string]string{}
			for _, f := range latest.Findings {
				said[f.Key] = pool.SaidText(peers, pool.KindOf(f.Key, f.Host, words))
			}
			for i := range v.First {
				v.First[i].Peers = said[v.First[i].Key]
			}
			for i := range v.Hosts {
				for j := range v.Hosts[i].Findings {
					v.Hosts[i].Findings[j].Peers = said[v.Hosts[i].Findings[j].Key]
				}
			}
		}
		v.MoreQuestions = more
		// A finding whose updaters found nothing newer says so, in place of a
		// Fix this that would only look again.
		byKey := map[string]assess.Finding{}
		for _, f := range latest.Findings {
			byKey[f.Key] = f
		}
		tries := agent.LoadTries(env)
		ch, cerr := charter.Load(filepath.Join(env, "CHARTER.md"))
		local := ""
		if cerr != nil {
			ch = nil
		} else {
			local = fix.LocalHost(env, ch, now)
		}
		tried := func(f assess.Finding) string { return triedWords(tries, f, triesAlone(ch, local, f)) }
		took := loadTaken(env, local)
		for i := range v.First {
			v.First[i].Waiting = Waiting(env, byKey[v.First[i].Key], now)
			v.First[i].Tried = tried(byKey[v.First[i].Key])
		}
		// "Suggest a fix" only where a model would have something to pick from.
		var snaps map[string]*snapshot.Snapshot
		if live != nil && live.CanDraft {
			snaps, _, _ = snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
		}
		for i := range v.Hosts {
			for j := range v.Hosts[i].Findings {
				d := &v.Hosts[i].Findings[j]
				d.Waiting = Waiting(env, byKey[d.Key], now)
				if d.TookBack = took.words(byKey[d.Key]); d.TookBack == "" {
					d.Tried = tried(byKey[d.Key]) // it does not try again what was taken back
				}
				if f, ok := byKey[d.Key]; ok && remote != nil && remote.Fix != nil && d.Fixable && d.Waiting == "" {
					d.PhoneFix = remote.Fix(f)
				}
				if f, ok := byKey[d.Key]; ok && snaps != nil {
					d.Draft = fix.Offers(f, snaps[f.Host])
				}
			}
		}
		if live != nil && live.CanFix {
			v.FixAll = fixAllView(env, now)
		}
		stem := strings.TrimSuffix(runs[len(runs)-1].file, "-findings.json") + "-report"
		for ext, dst := range map[string]*string{".md": &v.Report, ".pdf": &v.PDF} {
			if _, err := os.Stat(filepath.Join(env, "reports", stem+ext)); err == nil {
				*dst = stem + ext
			}
		}
	case live != nil:
		abs, _ := filepath.Abs(env)
		v = dashView{Environment: filepath.Base(abs), Written: now.UTC().Format("2006-01-02 15:04 UTC"), Class: "note",
			Headline: "No assessment yet", Subline: "whitehat has not read a computer yet. Under Tools, This computer, press \"Check this computer again\"; \"Run doctor\" there shows what else is missing."}
	default:
		return nil, fmt.Errorf("%w in %s; run: whitehat assess -env %s", ErrNoAssessment, filepath.Join(env, "reports"), wording.Arg(env))
	}
	v.Alone = aloneView(env, now)
	v.Agent = agentView(env, now)
	v.Cases, v.ClosedCases = casesView(env, now)
	if c, err := charter.Load(filepath.Join(env, "CHARTER.md")); err == nil {
		local := fix.LocalHost(env, c, now)
		follow := Followups(env, local, now)
		v.Follow = followView(follow)
		v.Take, v.TakeAway = takeView(env, local, follow)
		v.Alone.markTaken(env, local, v.Take)
	}
	v.FormAction = "'none'"
	if remote != nil && remote.Token != nil {
		v.FormAction = "'self'"
	}
	if live != nil {
		v.Live, v.FormAction = live, "'self'"
		// The live page is also the answer to a button press, at /run/<id>.
		// A relative link from there would point at /run/<file>, which does
		// not exist, so the live page links from the root.
		if v.Report != "" {
			v.Report = "/" + v.Report
		}
		if v.PDF != "" {
			v.PDF = "/" + v.PDF
		}
	}
	v.Version = Version
	var b bytes.Buffer
	if err := dashboardTmpl.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Open returns the findings of the newest assessment that are still open
// (those whitehat fixed since and those the owner said they expect are left
// out, see expected.go), which of them were not in the
// assessment before it, and when that newest assessment ran.
func Open(env string, now time.Time) (open []assess.Finding, isNew map[string]bool, at time.Time, err error) {
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return nil, nil, at, fmt.Errorf("no assessment found in %s; run: whitehat assess -env %s", filepath.Join(env, "reports"), wording.Arg(env))
	}
	latest := &runs[len(runs)-1]
	settle(env, latest)
	decided, _ := decide.Load(env)
	quiet(env, latest, decided)
	await(env, latest, now)
	was := map[string]bool{}
	if len(runs) > 1 {
		for _, f := range runs[len(runs)-2].Findings {
			was[f.Key] = true
		}
	}
	isNew = map[string]bool{}
	for _, f := range latest.stillOpen() {
		open = append(open, f)
		if len(runs) > 1 && !was[f.Key] {
			isNew[f.Key] = true
		}
	}
	return open, isNew, latest.At, nil
}

// Questions returns what whitehat asks the owner about the newest assessment
// (see internal/brief), at most max of them (0: all), and how many more wait.
func Questions(env string, now time.Time, max int) ([]brief.Question, int, error) {
	open, _, _, err := Open(env, now)
	if err != nil {
		return nil, 0, err
	}
	decided, _ := decide.Load(env)
	qs, more := brief.Questions(open, decided, brief.Load(env), max)
	return qs, more, nil
}

// dashQuestion is one question to the owner, as the page shows it.
type dashQuestion struct {
	brief.Question
	Class string
	// Peers is what people the owner shares decisions with answered about
	// this kind of finding, in words, or "" (internal/pool).
	Peers string
	// Token is set on the page for another device that may answer: what the
	// question's two buttons send (see Remote).
	Token string
}

// dashBrief is the newest briefing (internal/brief), as the page shows it.
type dashBrief struct {
	At, Summary string
	// Older: an assessment has run since the briefing was written.
	Older  bool
	Groups []dashBriefGroup
}

type dashBriefGroup struct {
	Title, Lead string
	Items       []dashBriefItem
}

type dashBriefItem struct {
	brief.Item
	Class string
}

func briefView(env string, latest time.Time) *dashBrief {
	b := brief.Newest(env)
	if b == nil {
		return nil
	}
	v := &dashBrief{At: b.At.UTC().Format("2006-01-02 15:04 UTC"), Summary: b.Summary(), Older: latest.After(b.Assessment)}
	for _, g := range brief.Groups {
		dg := dashBriefGroup{Title: g.Title, Lead: g.Lead}
		for _, it := range b.In(g.ID) {
			dg.Items = append(dg.Items, dashBriefItem{Item: it, Class: sevClass(it.Severity)})
		}
		if len(dg.Items) > 0 {
			v.Groups = append(v.Groups, dg)
		}
	}
	return v
}

// inventoryStamp is the collection time in an inventory file's name.
var inventoryStamp = regexp.MustCompile(`-(\d{8}T\d{6}Z)\.json$`)

// settle marks the findings of the newest run that whitehat has fixed since.
// A finding counts only when every fix it names is in the remediation log as
// done and confirmed by the fix's own check afterwards, on that host, later
// than the host's newest inventory. The next collection ends this: from then
// on the assessment says by itself whether the problem is gone.
//
// A finding whose fixes cover only part of what it is about is never marked:
// the rest is still there, and the owner has to see it.
func settle(env string, run *pastRun) {
	collected := collectedAt(env)
	for _, f := range run.Findings {
		if len(f.Fixes) == 0 || f.FixesPartial {
			continue
		}
		var last time.Time
		all := true
		for _, fx := range f.Fixes {
			at, ok := remediate.Settled(env, f.Host, fx.Kind, fx.Target, collected[f.Host])
			if !ok {
				all = false
				break
			}
			if at.After(last) {
				last = at
			}
		}
		if all {
			if run.settled == nil {
				run.settled = map[string]time.Time{}
			}
			run.settled[f.Key] = last
		}
	}
}

// Fixed returns, by key, when whitehat fixed each of these findings since its
// host was last collected (see settle). The findings are taken as one
// assessment's.
func Fixed(env string, findings []assess.Finding) map[string]time.Time {
	run := pastRun{Findings: findings}
	settle(env, &run)
	return run.settled
}

type dashFinding struct {
	Title, Host, Severity, Class string
	Detail, Todo, Evidence       string
	Since                        string
	Days                         int
	Exploited                    bool
	Key                          string // for the Fix buttons of the live page
	FixedAt                      string // set for a finding whitehat fixed since the last collection
	Fixable                      bool   // the finding names a built-in fix
	// Read is the page's action that reads the finding's host for the first
	// time (recheck, reread/<host>), for a host with no inventory yet.
	Read string
	// The owner's own newest answer about this finding, if any.
	Decided, DecidedAt, DecisionNote string
	Stale                            bool // the evidence has changed since that answer
	// StillOpen says why a finding the owner marked expected is open all the
	// same; "" when it was not marked expected.
	StillOpen string
	// Always is set when the owner may answer "always expect this here" about
	// this open finding (see Always): how many times in a row they answered
	// "I expect this" about it. Standing: they have said so.
	Always   int
	Standing bool
	// Peers is what people the owner shares decisions with answered about
	// this kind of finding on their own networks, in words; "" when nobody did.
	Peers string
	// ReadAgo and AsOf are set when the finding's host was last read more than
	// a day ago: "4 days ago", and the full note (see asof.go).
	ReadAgo, AsOf string
	// Waiting says that whitehat's updaters found nothing newer to install for
	// it (see Waiting); the page then shows that in place of Fix this.
	Waiting string
	// PhoneFix is the value this finding's Fix this carries on the page for
	// the owner's other devices; "" when that page cannot start its fix.
	PhoneFix string
	// Draft: the finding has no fix of its own, and names something a model
	// could pick a built-in fix for (fix.Offers).
	Draft bool
	// Tried says what whitehat's own tries to fix it by itself came to, and
	// what the fix answered (see triedWords); "" when it has not tried.
	Tried string
	// TookBack says that the owner took whitehat's fix of it back, and what
	// that means; "" when nobody did (see takenBack).
	TookBack string
}

type dashHost struct {
	Name, Class, Status   string
	Urgent, Plan, Minor   int
	Passed, Failed, Skips int
	Findings              []dashFinding
	// AsOf is set when the host was last read more than a day ago (asof.go).
	// Again is then the press of the live page that reads it again, when
	// whitehat can from here: "recheck" for this computer, "reread/<host>"
	// for another Windows host over the person's SSH access.
	AsOf, Again string
}

// dashTile is one count under the score. It is a link to the section that
// lists what it counts: a number in a box asks to be pressed.
type dashTile struct {
	N            int
	Label, Class string
	Href         string
}

type dashBar struct {
	X, Y, H, UY, UH int
	Label, Tip      string
}

// Version is the version of the program that writes the page. The command
// sets it at start; the page shows it in its top right corner.
var Version string

type dashView struct {
	Environment, Checked, Written string
	Version                       string
	AgeDays                       int
	Stale                         bool
	Class, Headline, Subline      string
	Tiles                         []dashTile
	First                         []dashFinding
	MoreUrgent                    int
	Hosts                         []dashHost
	Bars                          []dashBar
	ChartW                        int
	Compared                      string
	New, Resolved                 []dashFinding
	Coverage, Unread              []string
	Report, PDF                   string
	Live                          *Live
	FormAction                    string // the content policy's form-action source
	Likely, Warning               []HostAlert
	Brief                         *dashBrief // the newest briefing, or nil
	// Questions are what whitehat asks the owner about findings a briefing
	// left unsettled; MoreQuestions is how many more wait behind them.
	Questions     []dashQuestion
	MoreQuestions int
	// Alone is what whitehat did, and may do, to this computer without being
	// asked; nil while the charter does not allow it and it did nothing.
	Alone *dashAlone
	// Agent is the agent's list; Follow is where each fix of the last 30 days
	// stands (follow.go).
	Agent  *dashAgent
	Follow []dashFollow
	// Take is what there is to take back from here, TakeAway what only another
	// computer, or a hand, can (takeback.go).
	Take, TakeAway []dashTake
	// Cases are the open case files; ClosedCases is how many closed ones are kept.
	Cases       []dashCase
	ClosedCases int
	// Settled are findings of the last assessment that whitehat has fixed
	// since. They are left out of the score, the counts and the lists above,
	// and shown apart until the next collection confirms them.
	Settled []dashFinding
	// Expected are findings of the last assessment the owner said they
	// expect. They are left out of the score, the counts and the lists above
	// for as long as they are about the same things (expected.go).
	Expected []dashFinding
	// Waiting are findings of the last assessment with nothing to install
	// yet: they wait on the programs' makers (waiting.go). They are left out of
	// the score, the counts and the lists above until there is.
	Waiting []dashFinding
	// FixAll is the live page's button that fixes every open problem whitehat
	// can fix by itself; nil when fewer than two could go at one press.
	FixAll *dashFixAll
	// The score gauge. HasScore is false before the first assessment, and
	// while no computer has been read: nothing open is then nothing known.
	HasScore bool
	// FirstRead is the page's action that reads this computer when no
	// computer has been read yet (see markUnread).
	FirstRead              string
	Score, ScoreDash       int
	ScoreLabel, ScoreClass string
}

// scoreCost is what one open finding of each severity takes off the score.
var scoreCost = map[string]int{"critical": 25, "high": 15, "medium": 5, "low": 1}

// gaugeArc is the length of the gauge's full arc: three quarters of a circle
// of radius 80, as drawn in the page.
const gaugeArc = 377

// score turns the open findings into the number the gauge shows: 100 with
// nothing open, less for each finding by severity, 0 when the findings add up
// to a likely compromise. It says how much is open, not how safe a host is.
func score(open []assess.Finding, likely bool) (n int, label, class string) {
	n = 100
	for _, f := range open {
		n -= scoreCost[f.Severity]
	}
	if n < 0 || likely {
		n = 0
	}
	switch {
	case n >= 90:
		return n, "Excellent", "good"
	case n >= 70:
		return n, "Good", "good"
	case n >= 40:
		return n, "Needs work", "warn"
	}
	return n, "At risk", "bad"
}

// sevClass folds the five severities into the three levels the page shows.
func sevClass(sev string) string {
	switch sev {
	case "critical", "high":
		return "bad"
	case "medium":
		return "warn"
	}
	return "note"
}

func hostLabel(h string) string {
	if h == "" {
		return "Whole environment"
	}
	return h
}

func dashboardView(runs []pastRun, unread []string, now time.Time, decided []decide.Decision) dashView {
	const day = "2006-01-02"
	const stamp = "2006-01-02 15:04 UTC"
	latest := runs[len(runs)-1]
	firstSeen := map[string]time.Time{}
	for _, r := range runs {
		cur := map[string]bool{}
		for _, f := range r.Findings {
			cur[f.Key] = true
			if _, ok := firstSeen[f.Key]; !ok {
				firstSeen[f.Key] = r.At
			}
		}
		// A finding that went away and came back is open since it came back.
		for k := range firstSeen {
			if !cur[k] {
				delete(firstSeen, k)
			}
		}
	}
	item := func(f assess.Finding) dashFinding {
		first := firstSeen[f.Key]
		var own dashFinding
		if d := decide.Latest(decided, f.Key); d != nil {
			own.Decided, own.DecidedAt, own.DecisionNote = d.Verdict, d.At.UTC().Format(day), d.Note
			own.Stale = !decide.SameEvidence(d.Evidence, f.Evidence)
			if _, quieted := latest.expected[f.Key]; d.Verdict == "expected" && !quieted {
				switch {
				case d.Pending:
					own.StillOpen = wording.In("your answer waits for your confirmation. Press \"Confirm my answers\"; Windows asks once for all the answers that wait.")
				case d.Via != "":
					own.StillOpen = "the answer was given on another device, and only an answer at this computer takes a finding out of the open ones."
				case !covers(d, f):
					own.StillOpen = "it is about something more than when you answered, or it is more severe now. Look again."
					if ok, _ := always(f, decided); ok {
						own.Always = decide.Repeats(decided, f.Key, f.Host)
					}
				default:
					own.StillOpen = "this computer shows the signs of a likely compromise, and an answer never sets those aside."
				}
			}
		}
		return dashFinding{
			Decided: own.Decided, DecidedAt: own.DecidedAt, DecisionNote: own.DecisionNote, Stale: own.Stale, StillOpen: own.StillOpen, Always: own.Always,
			Standing: own.Decided == "expected" && decide.Latest(decided, f.Key).Standing,
			Title:    f.Title, Host: hostLabel(f.Host), Severity: f.Severity, Class: sevClass(f.Severity),
			Detail: f.Detail, Todo: f.Recommendation, Evidence: strings.Join(f.Evidence, ", "),
			Since: first.UTC().Format(day), Days: int(now.Sub(first).Hours() / 24), Exploited: len(f.KEV) > 0,
			Key: f.Key, Fixable: len(f.Fixes) > 0 || assess.IsDecoyReview(f.Key),
		}
	}
	var open, done, expected, waiting []assess.Finding
	for _, f := range latest.Findings {
		if _, ok := latest.settled[f.Key]; ok {
			done = append(done, f)
		} else if _, ok := latest.expected[f.Key]; ok {
			expected = append(expected, f)
		} else if _, ok := latest.waiting[f.Key]; ok {
			waiting = append(waiting, f)
		} else {
			open = append(open, f)
		}
	}
	sortFindings(open)
	sortFindings(done)
	sortFindings(expected)
	sortFindings(waiting)

	v := dashView{
		Environment: latest.Environment,
		Checked:     latest.At.UTC().Format(stamp),
		Written:     now.UTC().Format(stamp),
		AgeDays:     int(now.Sub(latest.At).Hours() / 24),
		Coverage:    latest.Coverage,
		Unread:      unread,
	}
	v.Stale = v.AgeDays >= staleDays
	// The owner's answers never take a sign from a host that shows two or
	// more, so leaving the expected findings out here changes the warnings only.
	v.Likely, v.Warning = Compromise(append(append([]assess.Finding(nil), open...), done...))
	for i := range v.Likely {
		v.Likely[i].Host = hostLabel(v.Likely[i].Host)
	}
	for i := range v.Warning {
		v.Warning[i].Host = hostLabel(v.Warning[i].Host)
	}

	for _, f := range done {
		d := item(f)
		d.FixedAt = latest.settled[f.Key].UTC().Format(stamp)
		v.Settled = append(v.Settled, d)
	}
	for _, f := range expected {
		v.Expected = append(v.Expected, item(f))
	}
	for _, f := range waiting {
		d := item(f)
		d.Waiting = latest.waiting[f.Key]
		v.Waiting = append(v.Waiting, d)
	}

	v.HasScore = true
	v.Score, v.ScoreLabel, v.ScoreClass = score(open, len(v.Likely) > 0)
	v.ScoreDash = v.Score * gaugeArc / 100

	n := map[string]int{}
	hosts := map[string]*dashHost{}
	host := func(name string) *dashHost {
		if hosts[name] == nil {
			hosts[name] = &dashHost{Name: hostLabel(name)}
		}
		return hosts[name]
	}
	for _, c := range latest.Checks {
		h := host(c.Host)
		switch c.Status {
		case "pass":
			h.Passed++
		case "fail":
			h.Failed++
		default:
			h.Skips++
		}
	}
	for _, f := range open {
		h, d := host(f.Host), item(f)
		n[d.Class]++
		switch d.Class {
		case "bad":
			h.Urgent++
			if len(v.First) < 3 {
				v.First = append(v.First, d)
			}
		case "warn":
			h.Plan++
		default:
			h.Minor++
		}
		h.Findings = append(h.Findings, d)
	}
	v.MoreUrgent = n["bad"] - len(v.First)

	names := make([]string, 0, len(hosts))
	for name := range hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h := hosts[name]
		switch {
		case h.Urgent > 0:
			h.Class, h.Status = "bad", "Act now"
		case h.Plan > 0:
			h.Class, h.Status = "warn", "Plan a fix"
		case h.Minor > 0:
			h.Class, h.Status = "note", "Minor notes"
		default:
			h.Class, h.Status = "good", "Nothing found"
		}
		if name == "" && len(h.Findings) == 0 {
			continue // environment-wide checks with nothing to show
		}
		v.Hosts = append(v.Hosts, *h)
	}

	switch {
	case n["bad"] > 0:
		v.Class, v.Headline = "bad", "Needs attention now"
		v.Subline = plural(n["bad"], "finding is", "findings are") + " critical or high. Start with the list below."
	case n["warn"] > 0:
		v.Class, v.Headline = "warn", "Some things to fix"
		v.Subline = "Nothing is urgent. " + plural(n["warn"], "finding", "findings") + " should be planned."
	case len(open) > 0:
		v.Class, v.Headline = "note", "In good shape"
		v.Subline = "Only minor notes are open."
	default:
		v.Class, v.Headline = "good", "Nothing found"
		v.Subline = "The last assessment raised no findings. See what was not checked, below."
	}

	var added, resolved []assess.Finding
	if len(runs) > 1 {
		prev := runs[len(runs)-2]
		v.Compared = prev.At.UTC().Format(stamp)
		was, is := map[string]bool{}, map[string]bool{}
		for _, f := range prev.Findings {
			was[f.Key] = true
		}
		for _, f := range open {
			is[f.Key] = true
			if !was[f.Key] {
				added = append(added, f)
			}
		}
		for _, f := range expected {
			is[f.Key] = true // set aside by the owner, which is not resolved
		}
		for _, f := range waiting {
			is[f.Key] = true // nothing to install yet, which is not resolved
		}
		for _, f := range done {
			is[f.Key] = true // fixed by whitehat and not yet confirmed: shown as that, once
		}
		for _, f := range prev.Findings {
			if !is[f.Key] {
				resolved = append(resolved, f)
			}
		}
		sortFindings(resolved)
		for _, f := range added {
			v.New = append(v.New, item(f))
		}
		for _, f := range resolved {
			v.Resolved = append(v.Resolved, item(f))
		}
	}
	v.Tiles = []dashTile{
		{n["bad"], "Act now", "bad", "#findings"},
		{n["warn"], "Plan a fix", "warn", "#findings"},
		{n["note"], "Minor", "note", "#findings"},
		{len(added), "New since last check", "plain", "#activity"},
		{len(resolved), "Resolved since last check", "plain", "#activity"},
	}

	// Trend: one bar per assessment, the urgent part drawn on top in red.
	shown := runs
	if len(shown) > trendRuns {
		shown = shown[len(shown)-trendRuns:]
	}
	const barW, gap, chartH = 26, 10, 90
	max := 1
	for _, r := range shown {
		if len(r.Findings) > max {
			max = len(r.Findings)
		}
	}
	for i, r := range shown {
		urgent := 0
		for _, f := range r.Findings {
			if sevClass(f.Severity) == "bad" {
				urgent++
			}
		}
		h, uh := len(r.Findings)*chartH/max, urgent*chartH/max
		label := r.At.UTC().Format("01-02")
		if i > 0 && label == shown[i-1].At.UTC().Format("01-02") {
			label = "" // several assessments on one day: date the first only
		}
		v.Bars = append(v.Bars, dashBar{
			X: i * (barW + gap), Y: chartH - h, H: h, UY: chartH - h, UH: uh,
			Label: label,
			Tip:   fmt.Sprintf("%s: %s open, %d critical or high", r.At.UTC().Format(stamp), plural(len(r.Findings), "finding", "findings"), urgent),
		})
	}
	v.ChartW = len(shown)*(barW+gap) - gap
	return v
}

var dashboardTmpl = template.Must(template.New("dashboard").Funcs(template.FuncMap{"ref": drawerRef, "side": dashSide, "cmds": Commands}).Parse(wording.In(dashboardPage)))

// dashSide is the overview's side bar: the live page's, or the file's.
func dashSide(l *Live) template.HTML {
	return template.HTML(sideNav("", l != nil, l != nil && l.Dev))
}

// drawerRef names the drawer of one finding in the page: a short name made
// from its key, which may hold any character a host or an account name does.
func drawerRef(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "d" + hex.EncodeToString(sum[:6])
}

// ProgressHTML is the card of a fix under way as it stands in the live page,
// for the page's script to put in place of the one it shows.
func ProgressHTML(p *Progress) ([]byte, error) {
	var b bytes.Buffer
	if err := dashboardTmpl.ExecuteTemplate(&b, "fixing", p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

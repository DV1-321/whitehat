// Package fix applies what a finding offers: "whitehat fix" and the Fix
// buttons of the live page.
//
// It adds no way of changing a computer of its own. A fix is either
//   - built in: a control or targeted fix from internal/remediate, which is a
//     compiled-in command that checks the computer before it acts; or
//   - picked by a local model, for a finding with no built-in fix, from a
//     list of those same built-in fixes (see proposal.go). The model writes
//     no command, and its pick never runs by itself: a person approves it.
//
// The charter decides how far this goes: auto_actions must not be none; a fix
// on another host needs remote_fixes: ssh and that host's ssh column; a
// model's pick needs model_fixes: approve.
package fix

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/hostname"
	"whitehat/internal/lastread"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// keyRe is what a finding's key looks like. A key is the only thing about a
// finding that is ever put on a command line or in an address.
var keyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,199}$`)

// ValidKey reports whether s can be a finding's key.
func ValidKey(s string) bool { return keyRe.MatchString(s) && !strings.Contains(s, "..") }

// Step is one built-in fix of a plan.
type Step struct {
	Kind, Target string
	Title, Does  string
}

// Plan is what whitehat would do about one finding, and where.
type Plan struct {
	Finding assess.Finding
	Host    charter.Host
	Local   bool   // the host is the computer whitehat runs on
	Dest    string // otherwise: where SSH reaches it
	Steps   []Step
	// Blocked says why nothing can be applied; empty when the plan can go
	// ahead. NoFix is set when the reason is that no built-in fix exists.
	Blocked string
	NoFix   bool
	Charter *charter.Charter
	// DecoyList is set for the finding that asks the person to look the decoy
	// list over (assess.IsDecoyReview). It has no steps: the person is shown
	// the list, and "whitehat fix -sha" keeps exactly what they were shown.
	DecoyList bool
	// AsYou: the steps run as the person, without administrator rights, on
	// the computer itself (remediate.Kind.AsYou). The page starts them
	// without Windows' prompt, and whitehat does not read the computer again
	// afterwards, which needs those rights: the step checks its own work.
	AsYou bool
	// env is the environment folder the plan was made from.
	env string
	// made is the logged fix this plan takes back (ForMade); nil for a plan
	// made from a finding.
	made *remediate.Made
}

// Latest returns the findings of the newest assessment.
func Latest(env string) ([]assess.Finding, error) {
	return newestWith(env, nil)
}

// newestWith returns the findings of the newest assessment for which has
// says true (nil: any).
func newestWith(env string, has func([]assess.Finding) bool) ([]assess.Finding, error) {
	files, _ := filepath.Glob(filepath.Join(env, "reports", "*-findings.json"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no assessment found in %s; run: whitehat assess -env %s", filepath.Join(env, "reports"), wording.Arg(env))
	}
	// The newest is the one the report shows as the newest (report.loadRuns):
	// by the time written inside, leaving out a file that cannot be read and
	// one dated after now. Going by the last name alone, one stray file would
	// stop every fix, or have a run that acts alone forget what the owner
	// said to leave.
	type past struct {
		At       time.Time        `json:"generated_at"`
		Findings []assess.Finding `json:"findings"`
	}
	sort.Strings(files)
	now := time.Now().UTC()
	var newest *past
	var bad error
	for _, f := range files {
		run, err := lastread.File(f, func(b []byte) (past, error) {
			var run past
			err := json.Unmarshal(b, &run)
			return run, err
		})
		if err != nil {
			bad = fmt.Errorf("%s: %v", f, err)
			continue
		}
		if run.At.After(now) || has != nil && !has(run.Findings) {
			continue
		}
		if newest == nil || !run.At.Before(newest.At) {
			r := run
			newest = &r
		}
	}
	if newest == nil {
		if bad != nil {
			return nil, bad
		}
		return nil, fmt.Errorf("no assessment found in %s; run: whitehat assess -env %s", filepath.Join(env, "reports"), wording.Arg(env))
	}
	// What was remembered is shared; the caller's list is its own.
	return append([]assess.Finding(nil), newest.Findings...), nil
}

// LocalHost names the charter host that is this computer, or "". It goes by
// the computer name each host's newest inventory reported, then by the
// charter's own names. Where neither is this computer's name to the letter (a
// Mac gets another domain on another network), the one host that can be this
// computer is it; with two such hosts none is.
func LocalHost(env string, c *charter.Charter, now time.Time) string {
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	said := func(h charter.Host) string {
		if s := snaps[h.Name]; s != nil {
			return s.First("system_info")["hostname"]
		}
		return ""
	}
	for _, h := range c.Hosts {
		if hostname.Exactly(said(h)) {
			return h.Name
		}
	}
	for _, h := range c.Hosts {
		if hostname.Exactly(h.Name) {
			return h.Name
		}
	}
	one := ""
	for _, h := range c.Hosts {
		name := said(h)
		if name == "" {
			name = h.Name
		}
		if !hostname.Is(name) {
			continue
		}
		if one != "" {
			return ""
		}
		one = h.Name
	}
	return one
}

// For builds the plan for one finding of the newest assessment. local is the
// charter host this computer is (see LocalHost).
func For(env, key, local string) (*Plan, error) {
	if !ValidKey(key) {
		return nil, fmt.Errorf("%q is not a finding's key", key)
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	findings, err := Latest(env)
	if err != nil {
		return nil, err
	}
	var of *assess.Finding
	for i := range findings {
		if findings[i].Key == key {
			of = &findings[i]
		}
	}
	if of == nil {
		return nil, fmt.Errorf("the newest assessment has no finding %q; it may be resolved already. Re-assess and look again", key)
	}
	return planFor(env, c, *of, local)
}

// ForUndo builds the plan for undoing whitehat's fixes of one finding. A fix
// that worked takes its finding away, so where the newest assessment no
// longer has it, the newest earlier one that did says which fixes it had;
// Undo then reverses those the log shows whitehat made, as before.
func ForUndo(env, key, local string) (*Plan, error) {
	if !ValidKey(key) {
		return nil, fmt.Errorf("%q is not a finding's key", key)
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	findings, err := newestWith(env, func(fs []assess.Finding) bool {
		for _, f := range fs {
			if f.Key == key {
				return true
			}
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("no assessment has a finding %q, so whitehat does not know which of its fixes to undo", key)
	}
	for _, f := range findings {
		if f.Key != key {
			continue
		}
		p, err := planFor(env, c, f, local)
		if err == nil && !p.DecoyList {
			p.Blocked = p.undoBlocked()
			p.NoFix = len(p.Steps) == 0
		}
		return p, err
	}
	return nil, fmt.Errorf("no assessment has a finding %q", key)
}

// planFor builds the plan for one finding under the charter c.
func planFor(env string, c *charter.Charter, f assess.Finding, local string) (*Plan, error) {
	p := &Plan{Charter: c, Finding: f, env: env}
	key := f.Key
	h, ok := c.Host(p.Finding.Host)
	if !ok {
		return nil, fmt.Errorf("finding %q is about %q, which is not a host of the charter", key, p.Finding.Host)
	}
	p.Host, p.Local, p.Dest = h, h.Name == local, h.SSH
	if assess.IsDecoyReview(key) {
		p.decoyList()
		return p, nil
	}
	mixed := p.addSteps()
	p.Blocked = p.blocked()
	if p.Blocked == "" {
		p.Blocked = p.nativeBlocked()
	}
	if p.Blocked == "" && mixed {
		p.Blocked = "This finding mixes fixes that run as you with fixes that need administrator rights, which whitehat does not do in one go. Nothing was changed."
	}
	if p.Blocked == "" && len(p.Steps) == 0 {
		p.NoFix = true
		p.Blocked = "whitehat has no built-in fix for this finding. Follow the steps under \"What to do\" by hand."
	}
	return p, nil
}

// addSteps makes the finding's built-in fixes the plan's steps, and sets AsYou
// when they run as the person. It reports whether only some of them do.
func (p *Plan) addSteps() (mixed bool) {
	mine := 0
	for _, fx := range p.Finding.Fixes {
		if n, ok := NativeByID(fx.Kind); ok {
			if n.Valid.MatchString(fx.Target) {
				p.Steps = append(p.Steps, Step{Kind: fx.Kind, Target: fx.Target, Title: fmt.Sprintf(n.Title, fx.Target), Does: n.Does})
				if n.AsYou {
					mine++
				}
			}
			continue
		}
		if title, does, err := remediate.Describe(fx.Kind, fx.Target); err == nil {
			p.Steps = append(p.Steps, Step{Kind: fx.Kind, Target: fx.Target, Title: title, Does: does})
			if remediate.AsYou(fx.Kind) {
				mine++
			}
		}
	}
	p.AsYou = mine > 0
	return mine > 0 && mine < len(p.Steps)
}

// decoyList makes p the plan for looking the decoy list over. Keeping the
// list as the person set it up changes nothing on the computer but
// whitehat's own list, so on the computer itself the charter's rules about
// changes do not come into it. The list of another Windows host is looked
// over from here only where the charter lets whitehat change things there
// over SSH: the whitehat installed there then keeps it (decoy.RemoteKeep).
func (p *Plan) decoyList() {
	p.DecoyList = true
	if p.Local {
		return
	}
	there := "Open whitehat's page there and press Fix this on this finding."
	switch {
	case p.Host.OS != "windows":
		p.Blocked = "The decoy list of " + p.Host.Name + " can only be looked over on " + p.Host.Name + " itself. " + there
	case !p.Charter.Rules.FixesRemote() || !remediate.ValidDest(p.Dest):
		p.Blocked = "The decoy list of " + p.Host.Name + " can only be looked over on " + p.Host.Name + " itself while the charter does not let whitehat change things there. " + there +
			"\nTo look it over from this page instead, the charter needs the rule remote_fixes: ssh and an ssh value (user@address) in the row of " + p.Host.Name + " (only you edit the charter)."
	}
}

// blocked gives the charter's or the host's reason against changing anything.
func (p *Plan) blocked() string {
	switch {
	case p.Charter.Rules.AutoActions == "none":
		return "The charter says auto_actions: none, so whitehat only reports.\nTo let it fix things when you ask: open whitehat's Settings, \"What whitehat does alone\", choose \"Fix what I press Fix this on\" and press Save. Or run: whitehat alone -rules auto_actions=approve"
	case p.Host.OS != "windows" && !p.RunsAnywhere() && !p.nativeOn():
		return "whitehat can only fix Windows hosts so far, and " + p.Host.Name + " is " + p.Host.OS + "."
	case p.Local:
		return ""
	case p.hasNative():
		return "This is done on " + p.Host.Name + " itself: open whitehat's page there and press Fix this on this finding."
	case p.AsYou:
		return "This fix runs as you, on " + p.Host.Name + " itself, because what it changes is in your own folder there. Open whitehat's page on " + p.Host.Name + " and press Fix this on this finding."
	case !p.Charter.Rules.FixesRemote():
		return p.Host.Name + " is not this computer, and the charter does not allow fixes on other hosts.\nEither run whitehat on " + p.Host.Name + " itself, or allow it by adding this row to the Rules table of CHARTER.md (only you edit the charter):\n    | remote_fixes | ssh |"
	case p.Dest == "":
		return p.Host.Name + " is not this computer, and the charter does not say how to reach it.\nAdd an ssh column to the Hosts table of CHARTER.md with user@address in the row of " + p.Host.Name + "."
	case !remediate.ValidDest(p.Dest):
		return "The charter's ssh value for " + p.Host.Name + " is not of the form user@host."
	}
	return ""
}

// Where says where the plan acts, in words.
func (p *Plan) Where() string {
	if p.Local {
		return "THIS computer (" + p.Host.Name + ")"
	}
	return p.Host.Name + ", over your SSH access to " + p.Dest
}

// Describe is the text a person reads before agreeing.
func (p *Plan) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding: %s\nOn: %s\n\n", p.Finding.Title, p.Where())
	if p.Blocked != "" {
		b.WriteString(p.Blocked + "\n")
		return b.String()
	}
	b.WriteString("whitehat would do this:\n")
	for i, s := range p.Steps {
		fmt.Fprintf(&b, "  %d. %s\n     %s\n", i+1, s.Title, s.Does)
	}
	if p.AsYou {
		b.WriteString("\nIt first checks the computer itself and does nothing when the finding is already gone. It runs as you, without administrator rights.\n" +
			"Every change is written to " + remediate.LogWords + ".\n")
		return b.String()
	}
	undoable := 0
	var lasting []string
	for _, s := range p.Steps {
		switch w := remediate.Lasting(s.Kind, s.Target); {
		case w == "" || IsNative(s.Kind):
			undoable++
		case !slices.Contains(lasting, w):
			lasting = append(lasting, w)
		}
	}
	b.WriteString("\nEach step first checks the computer itself and is skipped when there is nothing to do.\n")
	undo := "whitehat fix -env <this folder> -undo -key " + p.Finding.Key
	if len(lasting) == 0 {
		b.WriteString("Nothing is deleted. Every change is written to " + remediate.LogWords + " and can be undone with: " + undo + "\n")
		return b.String()
	}
	w := strings.Join(lasting, "; ")
	b.WriteString("Every change is written to " + remediate.LogWords + ". " + strings.ToUpper(w[:1]) + w[1:])
	b.WriteString(".\n")
	if undoable > 0 {
		// The command ends its own line: a period after it would be copied
		// with the key, and name a finding that does not exist.
		b.WriteString("The other changes can be undone with: " + undo + "\n")
	}
	return b.String()
}

// AsksFirst reports whether the page shows the plan and waits for a second
// press: when a step removes something whitehat cannot put back (the old
// Python of python-line), and for every fix of whitehat's own code (blocking
// an address), which changes what this computer may talk to. Switching a
// protection on, installing an update (a control, or a targeted fix such as
// node-line) or disabling something that Undo enables again takes one press.
func (p *Plan) AsksFirst() bool {
	for _, s := range p.Steps {
		if IsNative(s.Kind) {
			return true
		}
		if s.Kind != "control" && !remediate.Undoable(s.Kind, s.Target) && !remediate.Updates(s.Kind) {
			return true
		}
	}
	return false
}

// Commands lists the exact command of each step, for a person who wants to
// read them before agreeing (whitehat fix -commands). Describe leaves them
// out.
func (p *Plan) Commands() string {
	var b strings.Builder
	for i, s := range p.Steps {
		if IsNative(s.Kind) {
			fmt.Fprintf(&b, "%d. %s\n(whitehat does this with its own code, not with a command.) %s\n\n", i+1, s.Title, s.Does)
			continue
		}
		fmt.Fprintf(&b, "%d. %s\n%s\n\n", i+1, s.Title, remediate.Command(s.Kind, s.Target))
	}
	return b.String()
}

// Options for Apply and Undo.
type Options struct {
	LogDir string
	Now    time.Time
	Run    remediate.Runner // nil: this computer, or SSH for another host
	// Mode is how the log names who started the fix: "" is a person who asked;
	// remediate.ModeAlone is whitehat by itself (finding_fixes: alone).
	Mode string
	// Step, when set, is told before each step of Apply starts: the i-th
	// (from 0) of n.
	Step func(i, n int, s Step)
}

func (o Options) mode() string {
	if o.Mode == "" {
		return "asked"
	}
	return o.Mode
}

func (p *Plan) runner(opt Options) remediate.Runner {
	switch {
	case opt.Run != nil:
		return opt.Run
	case p.Local:
		return remediate.Local
	}
	return remediate.SSH(p.Dest)
}

// Minutes is how long the plan's steps may take together: three minutes each,
// or what the catalogue allows a fix that installs updates.
func (p *Plan) Minutes() int {
	n := 0
	for _, s := range p.Steps {
		m := 3
		if s.Kind == "control" {
			for _, c := range remediate.Controls {
				if c.ID == s.Target && c.Minutes > m {
					m = c.Minutes
				}
			}
		} else if k, ok := remediate.KindByID(s.Kind); ok && k.Minutes > m {
			m = k.Minutes
		} else if n, ok := NativeByID(s.Kind); ok && n.Minutes > m {
			m = n.Minutes
		}
		n += m
	}
	return n
}

// Apply carries out the plan's steps and reports on each.
func (p *Plan) Apply(ctx context.Context, opt Options) ([]remediate.Result, error) {
	if p.Blocked != "" {
		return nil, fmt.Errorf("%s", p.Blocked)
	}
	if p.DecoyList {
		return nil, fmt.Errorf("the decoy list is kept by looking it over, not by a command: press Fix this on the finding, or run: whitehat decoy review")
	}
	run := p.runner(opt)
	var out []remediate.Result
	for i, s := range p.Steps {
		if opt.Step != nil {
			opt.Step(i, len(p.Steps), s)
		}
		if n, ok := NativeByID(s.Kind); ok {
			if !p.Local {
				return out, fmt.Errorf("%s is done on %s itself", s.Title, p.Host.Name)
			}
			out = append(out, p.applyNative(ctx, n, s, opt))
			continue
		}
		out = append(out, remediate.ApplyOne(ctx, run, s.Kind, s.Target, p.Host.Name, remediate.Options{LogDir: opt.LogDir, Mode: opt.mode(), Now: opt.Now, Finding: p.Finding.Key, Away: !p.Local}))
	}
	return out, nil
}

// Undo reverses the plan's steps that the log shows whitehat made. It returns
// one line per step.
func (p *Plan) Undo(ctx context.Context, opt Options) []string {
	run := p.runner(opt)
	var out []string
	for _, s := range p.Steps {
		ro := remediate.Options{LogDir: opt.LogDir, Mode: "asked", Now: opt.Now, Where: p.madeOn(), Away: !p.Local}
		var err error
		back := ""
		if n, ok := NativeByID(s.Kind); ok {
			back, err = p.undoNative(ctx, n, s, opt)
		} else if s.Kind == "control" {
			err = remediate.Undo(ctx, run, s.Target, ro)
		} else {
			err = remediate.UndoOne(ctx, run, s.Kind, s.Target, p.madeOn(), ro)
		}
		if err != nil {
			out = append(out, "[not undone] "+s.Title+": "+err.Error())
		} else if back != "" {
			out = append(out, "[undone] "+s.Title+": "+back)
		} else {
			out = append(out, "[undone] "+s.Title)
		}
	}
	return out
}

// Lines renders results as text.
func Lines(results []remediate.Result) string {
	var b strings.Builder
	words := map[string]string{"ok": "already fine", "skip": "left alone", "fixed": "fixed", "failed": "FAILED", "error": "could not be checked", "bad": "still wrong", "stuck": "needs you", "left": "left as you decided", remediate.Held: "left alone on purpose"}
	for _, r := range results {
		fmt.Fprintf(&b, "[%s] %s", words[r.State], r.Title)
		if r.Detail != "" {
			b.WriteString(": " + r.Detail)
		}
		b.WriteString("\n")
	}
	return b.String()
}

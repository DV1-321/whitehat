package fix

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
	"whitehat/internal/safefile"
	"whitehat/internal/snapshot"
)

// A proposal is what a local model suggested for a finding that has no
// built-in fix of its own: a choice (Kind and Target) of one of whitehat's
// built-in fixes. The model wrote no command. It was shown a list whitehat
// made (Candidates) and pointed at one item (Suggest), or named one during an
// investigation (Choose). Either way:
//   - the charter must say model_fixes: approve;
//   - the choice is checked against the catalogue and the host's inventory;
//   - a person is shown the fix and must approve it;
//   - what runs is what was shown: it is stored with its SHA-256, and the run
//     names that hash;
//   - the compiled-in fix still looks at the computer itself before it acts.
//
// whitehat once also ran a single command that a model wrote, after a screen
// and a person's reading. It no longer does: a screen is a net with holes,
// and a refused draft was once run by hand. Command is kept only so that such
// a stored file is recognised and refused.
type Proposal struct {
	ID      string    `json:"id"`
	Key     string    `json:"finding"`
	Host    string    `json:"host"`
	Command string    `json:"command,omitempty"`
	Kind    string    `json:"kind,omitempty"`   // a choice: the built-in fix
	Target  string    `json:"target,omitempty"` // and what it acts on
	Undo    string    `json:"undo,omitempty"`
	Why     string    `json:"why,omitempty"`
	Model   string    `json:"model"`
	At      time.Time `json:"at"`
	SHA256  string    `json:"sha256"` // of Kind and Target
}

// sum is the hash that ties an approval to what was shown.
func (pr *Proposal) sum() string {
	text := pr.Command
	if pr.Kind != "" {
		text = "choice\x00" + pr.Kind + "\x00" + pr.Target
	}
	s := sha256.Sum256([]byte(text))
	return hex.EncodeToString(s[:])
}

func (pr *Proposal) store(env string) error {
	nb := make([]byte, 8)
	if _, err := rand.Read(nb); err != nil {
		return err
	}
	pr.ID, pr.SHA256 = hex.EncodeToString(nb), pr.sum()
	dir := filepath.Join(env, proposalDir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(pr, "", "  ")
	return safefile.Write(filepath.Join(dir, pr.ID+".json"), b, 0o640)
}

// guarded matches the services that protect or record. No model's choice may
// disable one, whatever folder it runs from.
var guarded = regexp.MustCompile(`(?i)^(windefend|mpssvc|bfe|wscsvc|securityhealthservice|sense|eventlog|wuauserv|osqueryd|mbamservice|sshd|wdnissvc|mdcoresvc|tailscale)$`)

// Choose records a model's choice of a built-in fix for one finding, after
// checking it. Nothing runs. The choice is refused unless:
//   - the finding has no built-in fix of its own and the charter says
//     model_fixes: approve (and everything else a fix needs);
//   - the fix is in whitehat's catalogue and the target looks as that kind's
//     targets must;
//   - the target is something the host's newest inventory lists, so a name
//     the model made up goes nowhere;
//   - it is not a service that protects or records.
//
// A choice that passes is still only shown to a person. And when it runs, the
// compiled-in fix looks at the computer itself and leaves alone anything that
// is not as its own check requires.
func Choose(env, key, local, model, kind, target, why string, now time.Time) (*Proposal, *Plan, error) {
	p, err := For(env, key, local)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case p.Blocked != "" && !p.NoFix:
		return nil, p, fmt.Errorf("%s", p.Blocked)
	case !p.NoFix:
		return nil, p, fmt.Errorf("whitehat has a built-in fix for this finding; use \"Fix this\" instead of a model's choice")
	case p.Charter.Rules.ModelFixes != "approve":
		return nil, p, fmt.Errorf("the charter does not allow fixes suggested by a model.\nTo allow suggestions that you read and approve one by one, add this row to the Rules table of CHARTER.md (only you edit the charter):\n    | model_fixes | approve |")
	}
	if err := p.checkChoice(env, kind, target, now); err != nil {
		return nil, p, fmt.Errorf("the model suggested the fix %q for %q, which whitehat will not offer: %v", feeds.Clean(kind), feeds.Clean(target), err)
	}
	pr := &Proposal{Key: key, Host: p.Host.Name, Kind: kind, Target: target, Why: feeds.Clean(why), Model: model, At: now}
	if err := pr.store(env); err != nil {
		return nil, p, err
	}
	return pr, p, nil
}

// checkChoice is the test a choice must pass when it is made and again
// when it is about to run.
func (p *Plan) checkChoice(env, kind, target string, now time.Time) error {
	if _, _, err := remediate.Describe(kind, target); err != nil {
		return err
	}
	if remediate.AsYou(kind) {
		return fmt.Errorf("that fix runs only when a person presses Fix this on the finding")
	}
	if kind == "control" {
		for _, c := range remediate.Controls {
			if c.ID == target && c.Manual {
				return fmt.Errorf("that protection is only ever fixed when a person names it")
			}
		}
		return nil
	}
	if kind == "signin-notice" {
		return nil
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	s := snaps[p.Host.Name]
	if s == nil {
		return fmt.Errorf("there is no inventory of %s to check the name against", p.Host.Name)
	}
	listed := false
	switch kind {
	case "service-disable":
		if guarded.MatchString(strings.TrimSpace(target)) {
			return fmt.Errorf("it is a service that protects or records")
		}
		for _, row := range s.Rows("services") {
			if strings.EqualFold(row["name"], target) || strings.EqualFold(row["display_name"], target) {
				if guarded.MatchString(row["name"]) {
					return fmt.Errorf("it is a service that protects or records")
				}
				listed = true
			}
		}
	case "task-disable":
		for _, row := range s.Rows("scheduled_tasks") {
			listed = listed || row["path"] == target
		}
	case "startup-disable":
		for _, row := range s.Rows("startup_items") {
			listed = listed || row["source"]+"|"+row["name"] == target
		}
	}
	if !listed {
		return fmt.Errorf("the newest inventory of %s lists nothing of that name", p.Host.Name)
	}
	return nil
}

const proposalDir = "proposals"

var proposalIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// updateOnly lists the categories of findings whose fix is a newer version of
// some software. A model is not asked about those: the right answer is the
// program's own updater, which those findings carry when whitehat has one.
var updateOnly = map[string]bool{"package-vulns": true, "pending-updates": true, "windows-updates": true, "updates": true, "lifecycle": true}

// Candidate is one built-in fix that could be offered for a finding.
type Candidate struct {
	Kind, Target string
	Title        string
}

// maxNamed is how many services, tasks and startup entries one finding may
// put on the list a model picks from.
const maxNamed = 12

// Candidates lists the built-in fixes a model may pick from for this finding.
// whitehat makes the list, not the model:
//   - a service, scheduled task or startup entry is on it only when the
//     host's newest inventory lists it, the finding names it, and the
//     inventory shows it running from a folder any user can write to: the
//     only sort those fixes act on, so nothing is offered that the fix would
//     then leave alone;
//   - each has passed the test a choice must pass (checkChoice).
//
// The protections are not on it. One that is off has a finding of its own,
// with Fix this; offered here it would only ever answer "already fine".
//
// So a model can only point at something on the list, and the compiled-in fix
// still looks at the computer itself before it acts.
func (p *Plan) Candidates(env string, now time.Time) []Candidate {
	var out []Candidate
	add := func(kind, target string) {
		if p.checkChoice(env, kind, target, now) != nil {
			return
		}
		if title, _, err := remediate.Describe(kind, target); err == nil {
			out = append(out, Candidate{Kind: kind, Target: target, Title: title})
		}
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	for _, c := range named(p.Finding, snaps[p.Host.Name]) {
		if len(out) < maxNamed {
			add(c.Kind, c.Target)
		}
	}
	return out
}

// named lists the services, scheduled tasks and startup entries of a host's
// inventory that a finding names and that run from a folder any user can
// write to: what a targeted fix could act on.
func named(f assess.Finding, s *snapshot.Snapshot) []Candidate {
	if s == nil {
		return nil
	}
	parts := append([]string{f.Title, f.Detail}, f.Substance...)
	for _, v := range f.Facts {
		parts = append(parts, v)
	}
	text := strings.ToLower(strings.Join(parts, "\n"))
	in := func(names ...string) bool {
		for _, n := range names {
			if n = strings.ToLower(strings.TrimSpace(n)); len(n) >= 4 && strings.Contains(text, n) {
				return true
			}
		}
		return false
	}
	var out []Candidate
	for _, row := range s.Rows("services") {
		if assess.RunsFromTemp(row["path"]) && in(row["name"], row["display_name"]) {
			out = append(out, Candidate{Kind: "service-disable", Target: row["name"]})
		}
	}
	for _, row := range s.Rows("scheduled_tasks") {
		if assess.RunsFromTemp(row["action"]) && in(row["path"], row["name"]) {
			out = append(out, Candidate{Kind: "task-disable", Target: row["path"]})
		}
	}
	for _, row := range s.Rows("startup_items") {
		if assess.RunsFromTemp(row["path"]) && in(row["name"]) {
			out = append(out, Candidate{Kind: "startup-disable", Target: row["source"] + "|" + row["name"]})
		}
	}
	return out
}

// Offers reports whether a finding without a fix of its own names something
// a model could be shown to pick from (see Candidates), going by the host's
// newest inventory. The page offers "Suggest a fix" only then: for any other
// finding the model would be asked and have nothing to point at.
func Offers(f assess.Finding, s *snapshot.Snapshot) bool {
	return len(f.Fixes) == 0 && !updateOnly[f.Category] && len(named(f, s)) > 0
}

// Picker asks a model which items of a fixed list fit a request, and returns
// their ids, best first (llm.Pick). Its answer is only ever read as ids from
// that list.
type Picker func(ctx context.Context, request string, choices []llm.Choice) ([]string, error)

// Suggest has a model pick one built-in fix for a finding that has none of
// its own, and stores the choice. Nothing runs. The model writes no command
// and names nothing itself: it is shown whitehat's list (Candidates) and
// answers with one item's id, or with none. What it picked goes through
// Choose, like any choice, and is then only shown to a person.
func Suggest(ctx context.Context, env, key, local, model string, pick Picker, now time.Time) (*Proposal, *Plan, error) {
	p, err := For(env, key, local)
	if err != nil {
		return nil, nil, err
	}
	steps := feeds.Clean(p.Finding.Recommendation)
	switch {
	case p.Blocked != "" && !p.NoFix:
		return nil, p, fmt.Errorf("%s", p.Blocked)
	case !p.NoFix:
		return nil, p, fmt.Errorf("whitehat has a built-in fix for this finding; use \"Fix this\" instead of a model's suggestion")
	case p.Charter.Rules.ModelFixes != "approve":
		return nil, p, fmt.Errorf("the charter does not allow fixes suggested by a model.\nTo allow suggestions that you read and approve one by one, add this row to the Rules table of CHARTER.md (only you edit the charter):\n    | model_fixes | approve |")
	case updateOnly[p.Finding.Category]:
		return nil, p, fmt.Errorf("this finding is fixed by updating software, which none of the fixes a model may pick does, so no model was asked. Follow the finding's own steps: %s", steps)
	case pick == nil:
		return nil, p, fmt.Errorf("no local model is configured; start the page with -model <name>")
	}
	cands := p.Candidates(env, now)
	if len(cands) == 0 {
		return nil, p, fmt.Errorf("none of the built-in fixes fits this finding, so no model was asked. Follow the finding's own steps: %s", steps)
	}
	choices := make([]llm.Choice, len(cands))
	byID := map[string]Candidate{}
	for i, c := range cands {
		id := fmt.Sprintf("f%d", i+1)
		choices[i], byID[id] = llm.Choice{ID: id, Text: feeds.Clean(c.Title)}, c
	}
	ids, err := pick(ctx, "Fix this security finding on a Windows computer, if one item does: "+p.Finding.Title+". "+p.Finding.Detail, choices)
	if err != nil {
		return nil, p, fmt.Errorf("the model did not answer: %v", err)
	}
	if len(ids) == 0 {
		return nil, p, fmt.Errorf("the model found that none of whitehat's %d built-in fixes fits this finding. Follow the finding's own steps: %s", len(cands), steps)
	}
	c, ok := byID[ids[0]]
	if !ok {
		return nil, p, fmt.Errorf("the model named something that is not on whitehat's list, so nothing is offered. Follow the finding's own steps: %s", steps)
	}
	why := fmt.Sprintf("It picked this from the %d built-in fixes whitehat listed for this finding.", len(cands))
	pr, _, err := Choose(env, key, local, model, c.Kind, c.Target, why, now)
	if err != nil {
		return nil, p, err
	}
	return pr, p, nil
}

// Describe is the text a person reads before approving a proposal.
func (pr *Proposal) Describe(p *Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding: %s\nOn: %s\n\n", p.Finding.Title, p.Where())
	if pr.Kind != "" {
		title, does, _ := remediate.Describe(pr.Kind, pr.Target)
		fmt.Fprintf(&b, "The model %s suggests this built-in fix. The model wrote no command; the fix is whitehat's own:\n\n    %s\n    %s\n\n", pr.Model, title, does)
		if pr.Why != "" {
			fmt.Fprintf(&b, "Its reason: %s\n\n", pr.Why)
		}
		b.WriteString("The fix first checks the computer itself and does nothing when the thing is gone, already off, or not what its own check requires.\n")
		if w := remediate.Lasting(pr.Kind, pr.Target); w == "" {
			b.WriteString("Nothing is deleted. The change is written to " + remediate.LogWords + " and can be undone with: whitehat fix -env <this folder> -undo -proposal " + pr.ID + "\n")
		} else {
			b.WriteString("The change is written to " + remediate.LogWords + ". " + strings.ToUpper(w[:1]) + w[1:] + ".\n")
		}
		b.WriteString("Nothing has been done yet.\n")
		return b.String()
	}
	b.WriteString("This is not a choice of a built-in fix, and whitehat runs nothing else for a model.\n")
	return b.String()
}

// LoadProposal reads a stored proposal and checks that its command is the one
// with the given SHA-256, so what runs is what was shown.
func LoadProposal(env, id, sha string) (*Proposal, error) {
	if !proposalIDRe.MatchString(id) {
		return nil, fmt.Errorf("%q is not a proposal", id)
	}
	b, err := os.ReadFile(filepath.Join(env, proposalDir, id+".json"))
	if err != nil {
		return nil, fmt.Errorf("proposal %s was not found", id)
	}
	var pr Proposal
	if err := json.Unmarshal(b, &pr); err != nil {
		return nil, err
	}
	if got := pr.sum(); pr.ID != id || got != sha || got != pr.SHA256 || pr.Kind == "" || pr.Command != "" {
		return nil, fmt.Errorf("proposal %s is not what was shown; nothing was run", id)
	}
	return &pr, nil
}

// LoadChoice reads a stored choice of a built-in fix by its ID alone, for
// undoing it. The file must still be the one that was stored.
func LoadChoice(env, id string) (*Proposal, error) {
	if !proposalIDRe.MatchString(id) {
		return nil, fmt.Errorf("%q is not a proposal", id)
	}
	b, err := os.ReadFile(filepath.Join(env, proposalDir, id+".json"))
	if err != nil {
		return nil, fmt.Errorf("proposal %s was not found", id)
	}
	var pr Proposal
	if err := json.Unmarshal(b, &pr); err != nil {
		return nil, err
	}
	if pr.ID != id || pr.Kind == "" || pr.Command != "" || pr.sum() != pr.SHA256 {
		return nil, fmt.Errorf("proposal %s is not a stored choice of a built-in fix; only those can be undone this way", id)
	}
	return &pr, nil
}

// UndoChoice reverses a chosen built-in fix that the log shows whitehat
// made.
func (pr *Proposal) UndoChoice(ctx context.Context, env, local string, opt Options) error {
	p, err := For(env, pr.Key, local)
	if err != nil {
		// The finding may be gone because the fix worked; the host is enough.
		c, cerr := charter.Load(filepath.Join(env, "CHARTER.md"))
		if cerr != nil {
			return cerr
		}
		h, ok := c.Host(pr.Host)
		if !ok {
			return fmt.Errorf("%q is not a host of the charter", pr.Host)
		}
		p = &Plan{Charter: c, Host: h, Local: h.Name == local, Dest: h.SSH}
		p.Blocked = p.blocked()
	}
	if p.Blocked != "" && !p.NoFix && !p.Local { // here it is the owner's to take back
		return fmt.Errorf("%s", p.Blocked)
	}
	if p.Host.Name != pr.Host {
		return fmt.Errorf("the proposal was made for %s, and the finding is now about %s", pr.Host, p.Host.Name)
	}
	ro := remediate.Options{LogDir: opt.LogDir, Mode: "asked", Now: opt.Now, Where: pr.Host, Away: !p.Local}
	if pr.Kind == "control" {
		return remediate.Undo(ctx, p.runner(opt), pr.Target, ro)
	}
	return remediate.UndoOne(ctx, p.runner(opt), pr.Kind, pr.Target, pr.Host, ro)
}

// Run carries out an approved proposal. Every rule is checked again here,
// because this may be a different, elevated process from the one that showed
// the command.
func (pr *Proposal) Run(ctx context.Context, env, local string, opt Options) (string, error) {
	p, err := For(env, pr.Key, local)
	if err != nil {
		return "", err
	}
	switch {
	case p.Blocked != "" && !p.NoFix:
		return "", fmt.Errorf("%s", p.Blocked)
	case p.Charter.Rules.ModelFixes != "approve":
		return "", fmt.Errorf("the charter does not allow fixes suggested by a model (model_fixes)")
	case p.Host.Name != pr.Host:
		return "", fmt.Errorf("the proposal was made for %s, and the finding is now about %s", pr.Host, p.Host.Name)
	case opt.Now.Sub(pr.At) > 24*time.Hour:
		return "", fmt.Errorf("the proposal is more than a day old; ask for a new one")
	}
	if pr.Kind != "" {
		if err := p.checkChoice(env, pr.Kind, pr.Target, opt.Now); err != nil {
			return "", fmt.Errorf("whitehat will not apply this fix: %v", err)
		}
		r := remediate.ApplyOne(ctx, p.runner(opt), pr.Kind, pr.Target, pr.Host, remediate.Options{LogDir: opt.LogDir, Mode: "asked, chosen by model:" + pr.Model, Now: opt.Now, Finding: pr.Key})
		out := Lines([]remediate.Result{r})
		if r.State == "failed" || r.State == "error" {
			return out, fmt.Errorf("the fix did not go through")
		}
		return out, nil
	}
	return "", fmt.Errorf("this is a command a model wrote, and whitehat no longer runs those; ask for a suggestion again")
}

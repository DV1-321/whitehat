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
	"whitehat/internal/snapshot"
)

// A proposal is what a local model suggested for a finding that has no
// built-in fix of its own. There are two sorts.
//
// A choice (Kind and Target set) names one of whitehat's built-in fixes. The
// model wrote no command: it pointed at a compiled-in fix, and that fix still
// looks at the computer itself before it acts. See Choose.
//
// A draft (Command set) is a command the model wrote. See Draft.
// Everything the model read came from a host or a feed, and its
// answer is not trusted either, so:
//   - the charter must say model_fixes: approve;
//   - the draft is screened (Screen) and refused when it deletes, downloads,
//     hides what it does or reaches for a known dangerous tool. The screen is
//     a net with holes, not a proof that a command is safe;
//   - the person is shown the exact command and must approve it. That
//     reading is the real control;
//   - what runs is the command that was shown: it is stored with its SHA-256,
//     and the run names that hash;
//   - the command, its outcome and the model's own undo line are logged.
//     whitehat does not run the undo line by itself.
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
	SHA256  string    `json:"sha256"` // of Command, or of Kind and Target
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
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(pr, "", "  ")
	return os.WriteFile(filepath.Join(dir, pr.ID+".json"), b, 0o640)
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

// refused lists what a drafted command may not contain. See Screen.
var refused = compile([]struct{ re, why string }{
	{`(?i)\b(remove-\w+|uninstall\w*|del|erase|rd|rmdir|rm|ri|clear-\w+|format(-\w+)?|cipher|diskpart|vssadmin|wbadmin)\b`, "it deletes or wipes something"},
	{`(?i)\b(stop-process|taskkill|kill|stop-computer|restart-computer|shutdown)\b`, "it kills a program or shuts the computer down"},
	{`(?i)\b(invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget|start-bitstransfer|bitsadmin|certutil)\b|downloadstring|downloadfile|net\.webclient|https?:|ftp:|\\\\`, "it reaches the network or another computer"},
	{`(?i)\b(invoke-expression|iex|invoke-command|icm|start-process|saps|start|add-type|new-object|cmd|wmic|rundll32|regsvr32|mshta|wscript|cscript|powershell|pwsh)\b|encodedcommand|frombase64string|\[\s*(system\.)?reflection`, "it starts another program or hides what it runs"},
	{`(?i)\b(new-localuser|add-localgroupmember|net1?\s+(user|localgroup)|set-localuser|enable-localuser|set-executionpolicy|new-service|sc(\.exe)?\s+(create|delete)|schtasks|register-scheduledtask|new-itemproperty|new-item|set-content|add-content|out-file|copy-item|move-item|rename-item|takeown|icacls|set-acl|bcdedit|netsh)\b`, "it creates, moves or re-permissions something"},
	{`(?i)\b(set-mppreference|add-mppreference)\b.*(\$true|\b1\b|exclusion)|\b(disable-netfirewallrule|remove-netfirewallrule|new-netfirewallrule)\b|-enabled\s+(false|\$false|0)\b.*firewall|firewall.*-enabled\s+(false|\$false|0)\b|enablelua.*\b0\b|disablerealtimemonitoring\s+(\$true|1)`, "it weakens a protection"},
	{`(?i)\b(wevtutil|auditpol|fsutil|manage-bde|disable-bitlocker|suspend-bitlocker|disable-computerrestore|limit-eventlog)\b|\breg(\.exe)?\s+(add|delete|import|load|unload|restore|copy)\b`, "it clears logs, turns off encryption or edits the registry with a tool whitehat does not screen"},
	{`(?i)\b(windefend|mpssvc|bfe|wscsvc|securityhealthservice|sense|eventlog|wuauserv|osqueryd|mbamservice)\b`, "it changes a service that protects or records"},
	{`(?i)defaultinboundaction\s+allow|\b(enable-psremoting|set-netfirewallrule|enable-netfirewallrule|winrm|enable-windowsoptionalfeature)\b|-action\s+allow`, "it opens the computer to others"},
	{`(?i)displayversion|currentversion\\uninstall|\bversion\b.*-value\b`, "it changes the version Windows shows for a program instead of the program"},
	{"[`>|&;]|\\$\\(", "it is more than one plain command"},
	{`(?i)[(){}\[\]+]|::|\s-(join|f|replace|split)\b|\.invoke\b|scriptblock`, "it builds its words out of pieces instead of saying them plainly"},
	{`(?i)\\(run|runonce|runonceex|image file execution options|winlogon|lsa|terminal server|windows defender|safeboot|services)\b|appinit_dlls|userinit|\bshell\b.*-value\b`, "it changes a part of the registry that starts programs or guards the computer"},
})

// plainStart is how a drafted command must begin: one built-in command by its
// full name, of a kind that sets, switches or restarts something. A path to a
// program, a script or a short name is none of those.
var plainStart = regexp.MustCompile(`(?i)^(set|enable|disable|stop|start|restart|update)-[a-z]+(\s|$)`)

type refusal struct {
	re  *regexp.Regexp
	why string
}

func compile(in []struct{ re, why string }) []refusal {
	out := make([]refusal, len(in))
	for i, x := range in {
		out[i] = refusal{regexp.MustCompile(x.re), x.why}
	}
	return out
}

// Screen refuses a drafted command that plainly breaks the rules for fixes:
// one line, plain characters, nothing that deletes, downloads, starts other
// programs, creates accounts or weakens a protection. Passing the screen does
// not make a command safe.
func Screen(command string) error {
	switch {
	case strings.TrimSpace(command) == "":
		return fmt.Errorf("there is no command")
	case len(command) > 300:
		return fmt.Errorf("the command is longer than 300 characters")
	}
	for _, r := range command {
		if r < 0x20 || r > 0x7e {
			return fmt.Errorf("the command contains a character that is not plain text")
		}
	}
	for _, x := range refused {
		if x.re.MatchString(command) {
			return fmt.Errorf("%s", x.why)
		}
	}
	if !plainStart.MatchString(strings.TrimSpace(command)) {
		return fmt.Errorf("it does not begin with one of Windows' own commands that set or switch something")
	}
	return nil
}

// updateOnly lists the categories of findings whose fix is a newer version of
// some software. A model is not asked about those: the right answer is the
// program's own updater, and a model that is asked anyway invents a download,
// or edits the version Windows shows so that the finding goes away while the
// weakness stays.
var updateOnly = map[string]bool{"package-vulns": true, "pending-updates": true, "windows-updates": true, "updates": true, "lifecycle": true}

// Asker asks a model for a draft.
type Asker func(ctx context.Context, f assess.Finding) (llm.Draft, error)

// Draft asks the model for a fix for one finding and stores it. Nothing runs.
func Draft(ctx context.Context, env, key, local, model string, ask Asker, now time.Time) (*Proposal, *Plan, error) {
	p, err := For(env, key, local)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case p.Blocked != "" && !p.NoFix:
		return nil, p, fmt.Errorf("%s", p.Blocked)
	case !p.NoFix:
		return nil, p, fmt.Errorf("whitehat has a built-in fix for this finding; use that instead of a model's draft")
	case p.Charter.Rules.ModelFixes != "approve":
		return nil, p, fmt.Errorf("the charter does not allow fixes drafted by a model.\nTo allow drafts that you read and approve one by one, add this row to the Rules table of CHARTER.md (only you edit the charter):\n    | model_fixes | approve |")
	case updateOnly[p.Finding.Category]:
		return nil, p, fmt.Errorf("this finding is fixed by updating software, and no single command of a model can do that safely, so no model was asked. Follow the finding's own steps: %s", feeds.Clean(p.Finding.Recommendation))
	case ask == nil:
		return nil, p, fmt.Errorf("no local model is configured; start the page with -model <name>")
	}
	d, err := ask(ctx, p.Finding)
	if err != nil {
		return nil, p, fmt.Errorf("the model did not answer: %v", err)
	}
	cmd := strings.TrimSpace(d.Command)
	why := feeds.Clean(d.Why)
	if cmd == "" {
		if why == "" {
			why = "It gave no reason."
		}
		return nil, p, fmt.Errorf("the model offered no command for this finding. %s", why)
	}
	if err := Screen(cmd); err != nil {
		// The refused command is not shown. It was shown once, and a person
		// took it for advice and ran it by hand: a download of a web page
		// saved as a program, and a version number written into the registry.
		return nil, p, fmt.Errorf("the model drafted a command that whitehat will not offer, because %v. The command is not shown, so that nobody runs it by hand. Follow the finding's own steps instead: %s", err, feeds.Clean(p.Finding.Recommendation))
	}
	undo := strings.TrimSpace(d.Undo)
	if Screen(undo) != nil {
		undo = ""
	}
	pr := &Proposal{Key: key, Host: p.Host.Name, Command: cmd, Undo: undo, Why: why, Model: model, At: now}
	if err := pr.store(env); err != nil {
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
			b.WriteString("Nothing is deleted. The change is written to " + remediate.LogName + " in the environment folder and can be undone with: whitehat fix -env <this folder> -undo -proposal " + pr.ID + "\n")
		} else {
			b.WriteString("The change is written to " + remediate.LogName + " in the environment folder. " + strings.ToUpper(w[:1]) + w[1:] + ".\n")
		}
		b.WriteString("Nothing has been done yet.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "The model %s drafted this command. whitehat did not write it and cannot vouch for it:\n\n    %s\n\n", pr.Model, pr.Command)
	if pr.Why != "" {
		fmt.Fprintf(&b, "Its reason: %s\n", pr.Why)
	}
	if pr.Undo != "" {
		fmt.Fprintf(&b, "Its way to undo it (whitehat will not run this for you):\n\n    %s\n", pr.Undo)
	} else {
		b.WriteString("It gave no usable way to undo it.\n")
	}
	b.WriteString("\nRead the command. It would run with administrator rights. The model read text that came from the host, and a host can lie.\n" +
		"If you are not sure what every part of it does, do not approve it; follow the finding's steps by hand.\nNothing has been done yet.\n")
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
	if got := pr.sum(); pr.ID != id || got != sha || got != pr.SHA256 || (pr.Kind != "" && pr.Command != "") {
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
	if p.Blocked != "" && !p.NoFix {
		return fmt.Errorf("%s", p.Blocked)
	}
	if p.Host.Name != pr.Host {
		return fmt.Errorf("the proposal was made for %s, and the finding is now about %s", pr.Host, p.Host.Name)
	}
	ro := remediate.Options{LogDir: opt.LogDir, Mode: "asked", Now: opt.Now, Where: pr.Host}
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
		return "", fmt.Errorf("the charter does not allow fixes drafted by a model (model_fixes)")
	case p.Host.Name != pr.Host:
		return "", fmt.Errorf("the proposal was made for %s, and the finding is now about %s", pr.Host, p.Host.Name)
	case opt.Now.Sub(pr.At) > 24*time.Hour:
		return "", fmt.Errorf("the proposal is more than a day old; ask for a new one")
	}
	if pr.Kind != "" {
		if err := p.checkChoice(env, pr.Kind, pr.Target, opt.Now); err != nil {
			return "", fmt.Errorf("whitehat will not apply this fix: %v", err)
		}
		r := remediate.ApplyOne(ctx, p.runner(opt), pr.Kind, pr.Target, pr.Host, remediate.Options{LogDir: opt.LogDir, Mode: "asked, chosen by model:" + pr.Model, Now: opt.Now})
		out := Lines([]remediate.Result{r})
		if r.State == "failed" || r.State == "error" {
			return out, fmt.Errorf("the fix did not go through")
		}
		return out, nil
	}
	if err := Screen(pr.Command); err != nil {
		return "", fmt.Errorf("whitehat will not run this command, because %v", err)
	}
	out, err := p.runner(opt)(ctx, pr.Command, "")
	outcome, detail := "ran", ""
	if err != nil {
		outcome, detail = "failed", err.Error()
	}
	remediate.LogCommand(opt.LogDir, opt.Now, pr.Host, "model:"+pr.Model, pr.Command, pr.Undo, outcome, detail)
	return out, err
}

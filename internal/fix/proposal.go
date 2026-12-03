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
	"whitehat/internal/feeds"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
)

// A proposal is a command a local model drafted for a finding that has no
// built-in fix. Everything the model read came from a host or a feed, and its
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
	Command string    `json:"command"`
	Undo    string    `json:"undo,omitempty"`
	Why     string    `json:"why,omitempty"`
	Model   string    `json:"model"`
	At      time.Time `json:"at"`
	SHA256  string    `json:"sha256"` // of Command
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
	{"[`>|&;]|\\$\\(", "it is more than one plain command"},
})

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
	return nil
}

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
		return nil, p, fmt.Errorf("the model drafted a command that whitehat will not offer, because %v:\n    %s", err, feeds.Clean(cmd))
	}
	undo := strings.TrimSpace(d.Undo)
	if Screen(undo) != nil {
		undo = ""
	}
	nb := make([]byte, 8)
	if _, err := rand.Read(nb); err != nil {
		return nil, p, err
	}
	sum := sha256.Sum256([]byte(cmd))
	pr := &Proposal{ID: hex.EncodeToString(nb), Key: key, Host: p.Host.Name, Command: cmd, Undo: undo, Why: why, Model: model, At: now, SHA256: hex.EncodeToString(sum[:])}
	dir := filepath.Join(env, proposalDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, p, err
	}
	b, _ := json.MarshalIndent(pr, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, pr.ID+".json"), b, 0o640); err != nil {
		return nil, p, err
	}
	return pr, p, nil
}

// Describe is the text a person reads before approving a proposal.
func (pr *Proposal) Describe(p *Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding: %s\nOn: %s\n\n", p.Finding.Title, p.Where())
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
	sum := sha256.Sum256([]byte(pr.Command))
	if got := hex.EncodeToString(sum[:]); pr.ID != id || got != sha || got != pr.SHA256 {
		return nil, fmt.Errorf("proposal %s is not the command that was shown; nothing was run", id)
	}
	return &pr, nil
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

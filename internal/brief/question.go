package brief

import (
	"sort"
	"strings"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// A question is what whitehat puts to the owner when a briefing could not
// settle a finding: two models disagree, a model was not sure, or a model gave
// nothing that could be used. It asks for the one thing no inventory holds:
// whether the owner did this, or means it to be so.
//
//   - The words of a question are whitehat's own, picked from the fixed list
//     below by the kind of finding. No model writes or chooses a question, so
//     a host that plants text in its inventory cannot put words in it.
//   - An answer is one of the two the owner could always give: "I expect
//     this" or "I do not expect this". It is recorded as a decision
//     (internal/decide) and changes nothing else.
//   - A question stands only while the finding is open on the evidence the
//     models looked at. New evidence means a new briefing first.

// MaxQuestions is how many questions the overview shows at a time.
const MaxQuestions = 5

// Question is one question to the owner about one open finding.
type Question struct {
	Key, Title, Host, Severity string
	Ask                        string // the question; "yes" means the owner expects the finding
	Why                        string // why whitehat asks
	Opinions                   []Opinion
	// Evidence is what the finding rests on now; an answer speaks for it.
	Evidence []string
}

// wording is the question for each kind of finding: the first part of its key
// and, where that says more, the last part. %s is not used: the host is put
// in place of HOST.
var wording = map[string]string{
	"change/admins":                   "Did you give this account administrator rights on HOST yourself?",
	"change/users":                    "Did you create this account on HOST yourself?",
	"change/ssh-keys":                 "Did you add this SSH key on HOST yourself?",
	"change/listeners":                "Did you install or start the program that now listens on HOST?",
	"change/hardware":                 "Did you plug this in, or change this hardware, on HOST yourself?",
	"change/apps":                     "Did you install these apps on HOST yourself?",
	"change/app-rights":               "Did you give these apps these rights on HOST yourself?",
	"change":                          "Did you make this change on HOST yourself?",
	"android/sideloaded":              "Did you install every one of these apps on HOST yourself, and do you still use them?",
	"android/special-access":          "Did you give these apps these rights on HOST yourself, and do you still want them to have them?",
	"android/install-sources":         "Do you still want these apps on HOST to be able to install other apps?",
	"android/integrity":               "Did you unlock or change the system of HOST yourself?",
	"android/wireless-debugging":      "Did you switch on wireless debugging on HOST yourself, and do you still use it?",
	"android/play-protect":            "Did you switch off Play Protect scanning on HOST yourself?",
	"android/screen-lock":             "Did you leave HOST without a screen lock on purpose?",
	"android":                         "Is this how you mean your phone HOST to be?",
	"autostart":                       "Did you install what starts by itself on HOST?",
	"decoy":                           "Did you change, move or delete these decoy files on HOST yourself?",
	"decoy/read":                      "Did you open these decoy files on HOST yourself, or with a program you run there (a backup, a sync or a search tool)?",
	"decoy/signin":                    "Did you try to sign in to the decoy account on HOST, or enable or change it, yourself?",
	"exposure":                        "Do you mean HOST to offer this to other computers?",
	"outside":                         "Do you mean HOST to be reachable from the internet this way?",
	"events/malware":                  "Do you know what was detected on HOST, and did you bring it there on purpose (a test file, a tool of yours)?",
	"events/malwarebytes":             "Do you know what was detected on HOST, and did you bring it there on purpose (a test file, a tool of yours)?",
	"events/protection-off":           "Did you switch this protection off on HOST yourself?",
	"events/log-cleared":              "Did you clear this log on HOST yourself?",
	"events/failed-logons":            "Were these failed sign-ins on HOST yours (a mistyped password, a script of yours)?",
	"events/service-path":             "Did you install this service on HOST yourself?",
	"events":                          "Was this you, or something you set up, on HOST?",
	"encryption/recovery-key-unsaved": "Do you keep the BitLocker recovery key of HOST somewhere other than HOST itself (printed, on a USB stick, in a password manager)?",
	"encryption/recovery-key-failed":  "Do you keep the BitLocker recovery key of HOST somewhere other than HOST itself (printed, on a USB stick, in a password manager)?",
	"encryption":                      "Did you leave this drive or storage on HOST this way on purpose (not connected just now, or not encrypted)?",
	"backup/restore-failed":           "Did you leave the folder of whitehat's test file out of HOST's backup on purpose?",
	"backup":                          "Is HOST backed up in a way whitehat cannot see (a backup server, a NAS, a cloud backup program)?",
	"ransomware":                      "Did you leave Windows' ransomware protection on HOST this way on purpose?",
	"unused":                          "Do you still need this on HOST, though nobody used it for 30 days?",
	"firewall":                        "Did you set the firewall on HOST this way on purpose?",
	"keys":                            "Do you recognise every one of these SSH keys on HOST as yours?",
	"tunnel":                          "Did you set up this remote access on HOST yourself?",
	"containers":                      "Did you start these containers on HOST with these rights on purpose?",
	"network":                         "Do you know every one of these devices on the network of HOST as yours?",
	"pattern":                         "Can you explain every one of these signs on HOST as something you did?",
	"programs":                        "Do you keep these older program versions on HOST on purpose?",
	"built":                           "Do you keep these programs on HOST as they are on purpose?",
	"":                                "Is this how you mean HOST to be?",
}

// ask returns the question for a finding.
func ask(key, host string) string {
	parts := strings.Split(key, "/")
	w, ok := wording[parts[0]+"/"+parts[len(parts)-1]]
	if !ok {
		if w, ok = wording[parts[0]]; !ok {
			w = wording[""]
		}
	}
	return strings.ReplaceAll(w, "HOST", host)
}

// unsettled says why a briefed item needs the owner's answer, or "" when the
// models settled it between them: every one gave a usable opinion, the same
// one, and it was not "not sure".
func unsettled(it Item) string {
	usable, verdicts := 0, map[string]bool{}
	var said []string
	for _, o := range it.Opinions {
		said = append(said, o.Model+" says "+o.Says())
		if o.Why != "" {
			usable++
			verdicts[o.Verdict] = true
		}
	}
	lead := ""
	switch {
	case usable == 0:
		lead = "No model gave an opinion that could be used"
	case len(verdicts) > 1:
		lead = "The models disagree"
	case verdicts["unsure"]:
		lead = "The model was not sure"
		if len(it.Opinions) > 1 {
			lead = "The models were not sure"
		}
	case usable < len(it.Opinions):
		lead = "Only one model gave an opinion that could be used"
	default:
		return ""
	}
	return lead + ": " + strings.Join(said, ", ") + "."
}

// Questions returns what whitehat asks the owner now, most severe first: one
// question for each open finding that the newest briefing about it left
// unsettled, on the evidence the finding still rests on, and that the owner
// has not answered on that evidence. At most max are returned (0: all); more
// is how many were left out.
func Questions(open []assess.Finding, decisions []decide.Decision, past []Briefing, max int) (qs []Question, more int) {
	newest := map[string]Item{}
	for _, b := range past { // oldest first, so a later briefing replaces an earlier one
		for _, it := range b.Items {
			newest[it.Key] = it
		}
	}
	fs := append([]assess.Finding(nil), open...)
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if sevOrder[a.Severity] != sevOrder[b.Severity] {
			return sevOrder[a.Severity] < sevOrder[b.Severity]
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Key < b.Key
	})
	for _, f := range fs {
		it, ok := newest[f.Key]
		if !ok || !decide.SameEvidence(it.Evidence, f.Evidence) {
			continue
		}
		if d := decide.Latest(decisions, f.Key); d != nil && decide.SameEvidence(d.Evidence, f.Evidence) {
			continue
		}
		why := unsettled(it)
		if why == "" {
			continue
		}
		if max > 0 && len(qs) >= max {
			more++
			continue
		}
		qs = append(qs, Question{Key: f.Key, Title: f.Title, Host: f.Host, Severity: f.Severity, Ask: ask(f.Key, f.Host), Why: why, Opinions: it.Opinions, Evidence: f.Evidence})
	}
	return qs, more
}

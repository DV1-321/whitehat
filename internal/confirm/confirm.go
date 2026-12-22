// Package confirm says what the window of "whitehat decisions -confirm" shows
// of the answers "I expect this" that wait for the owner's confirmation. The
// drill tries it with a disguised answer.
package confirm

import (
	"fmt"
	"strings"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/feeds"
	"whitehat/internal/wording"
)

// kinds are whitehat's own words for each kind of finding, by the first part
// of its key. The answer and the newest assessment both lie in the
// environment folder, which any program running as the owner can write, so
// both can call a finding by a harmless name; the key itself is what an
// answer sets aside, and these words come from whitehat, not from the folder.
var kinds = map[string]string{
	"alarmtest":        "whitehat's weekly test of its own alarms",
	"android":          "the security updates of a phone or tablet",
	"autostart":        "programs that start by themselves",
	"backup":           "backups",
	"badaddr":          "contact with an address on a list of known attackers",
	"banner":           "the warning notice before sign-in",
	"built":            "programs built without a basic protection",
	"change":           "apps that arrived from outside the app stores",
	"collector":        "how whitehat's collector ran",
	"containers":       "containers",
	"coverage":         "what whitehat could check",
	"custom":           "a rule of your own",
	"decoy":            "whitehat's decoys",
	"encryption":       "disk encryption",
	"events":           "the event logs, where signs of an attack show",
	"exposure":         "programs that other computers can reach",
	"firewall":         "the firewall",
	"firewall-outside": "the firewall, as another computer finds it",
	"k8s":              "the Kubernetes cluster",
	"kernel":           "the protections of the system's core, such as Secure Boot",
	"keys":             "secret files and keys",
	"lifecycle":        "a system that no longer gets security updates",
	"msrc":             "Microsoft's security updates",
	"network":          "devices on your network",
	"osv":              "known vulnerabilities in installed packages",
	"outside":          "ports that another computer can reach",
	"packages":         "installed packages with vulnerabilities",
	"pattern":          "several small signs together",
	"pending":          "updates that wait",
	"programs":         "installed programs with known vulnerabilities",
	"ransomware":       "Windows' ransomware protection",
	"reread":           "how fresh the inventory is",
	"router":           "the home router",
	"ssh":              "sign-ins with SSH",
	"ssh-in":           "sign-ins with SSH from other computers",
	"tunnel":           "a tunnel service",
	"unused":           "unused ports and accounts",
	"updates":          "automatic updates",
	"windows":          "Windows' updates and protection",
}

// Kind is whitehat's own words for the kind of finding a key is about, or ""
// for a kind it has no words for.
func Kind(key string) string {
	first, _, _ := strings.Cut(key, "/")
	return kinds[first]
}

// List is what the window shows of the answers that wait: the newest about
// each finding (earlier ones about the same finding are kept with it), under
// the title and severity the newest assessment (latest) gives that finding. A
// program that wrote an answer could have written any title into it, so the
// title in the answer is shown only beside the real one, where they differ;
// and since such a program could have changed the assessment too, each
// finding also gets whitehat's own words for its kind (Kind).
// n is the number of findings the answers are about.
func List(waiting []decide.Decision, latest []assess.Finding) (text string, n int) {
	newest := map[string]int{}
	var order []string
	for i, d := range waiting {
		k := d.Host + "\x00" + d.Key
		if _, seen := newest[k]; !seen {
			order = append(order, k)
		}
		newest[k] = i
	}
	now := map[string]assess.Finding{}
	for _, f := range latest {
		now[f.Host+"\x00"+f.Key] = f
	}
	var b strings.Builder
	for i, k := range order {
		d := waiting[newest[k]]
		always := ""
		if d.Standing {
			always = "  ALWAYS: also when it lists something more"
		}
		title, sev := d.Title, d.Severity
		f, known := now[k]
		if known {
			title, sev = f.Title, f.Severity
		}
		if sev == "" {
			sev = "severity not noted"
		}
		fmt.Fprintf(&b, "%2d. [%s] %s: %s%s\n", i+1, feeds.Clean(sev), feeds.Clean(d.Host), feeds.Clean(title), always)
		if kind := Kind(d.Key); kind != "" {
			fmt.Fprintf(&b, "    about %s (whitehat's own words for this kind of finding)\n", kind)
		} else {
			first, _, _ := strings.Cut(d.Key, "/")
			fmt.Fprintf(&b, "    whitehat has no words of its own for this kind of finding (%q)\n", feeds.Clean(first))
		}
		switch {
		case !known:
			fmt.Fprintf(&b, "    this finding is not in the newest assessment, so the title above is the one written in the answer\n")
		case feeds.Clean(d.Title) != feeds.Clean(f.Title):
			fmt.Fprintf(&b, "    the answer itself calls it %q\n", feeds.Clean(d.Title))
		}
		fmt.Fprintf(&b, "    answered %s", d.At.UTC().Format("2006-01-02 15:04 UTC"))
		if d.Note != "" {
			fmt.Fprintf(&b, ", with the words %q", feeds.Clean(d.Note))
		}
		b.WriteString("\n")
	}
	if more := len(waiting) - len(order); more > 0 {
		fmt.Fprintf(&b, "\nand %s about the same findings.\n", wording.Count(more, "earlier answer", "earlier answers"))
	}
	return b.String(), len(order)
}

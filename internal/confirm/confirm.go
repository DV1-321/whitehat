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
)

// List is what the window shows of the answers that wait: the newest about
// each finding (earlier ones about the same finding are kept with it), under
// the title and severity the newest assessment (latest) gives that finding. A
// program that wrote an answer could have written any title into it, so the
// title in the answer is shown only beside the real one, where they differ.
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
		fmt.Fprintf(&b, "\nand %d earlier answer(s) about the same findings.\n", more)
	}
	return b.String(), len(order)
}

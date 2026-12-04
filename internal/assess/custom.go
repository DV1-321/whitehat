package assess

import (
	"fmt"
	"path/filepath"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/rules"
	"whitehat/internal/snapshot"
)

// custom runs the checks the owner added (internal/rules) on one host. A
// check is data the owner approved: one table, a few comparisons, and the
// words of its finding. It can add a finding and nothing else.
func (r *run) custom(h charter.Host, s *snapshot.Snapshot) {
	for _, rule := range r.in.Rules {
		hit, raised, applies := rule.Eval(s)
		name := "added check " + rule.ID
		switch {
		case !applies:
			continue
		case !raised:
			r.check(h.Name, name, "pass", fmt.Sprintf("%d matching rows in %s", hit.Rows, rule.Table))
			continue
		}
		detail := rule.Why
		if rule.When == "none" {
			detail += "\nNo row of " + rule.Table + " on " + h.Name + " matches."
		} else {
			detail += "\n- " + strings.Join(hit.Lines, "\n- ")
			if hit.Rows > len(hit.Lines) {
				detail += fmt.Sprintf("\n(%d more rows match)", hit.Rows-len(hit.Lines))
			}
		}
		r.check(h.Name, name, "fail", fmt.Sprintf("%d matching rows in %s", hit.Rows, rule.Table))
		r.add(Finding{
			Key: "custom/" + h.Name + "/" + rule.ID, Host: h.Name, Category: "custom", Severity: rule.Severity,
			Title:          rule.Title + " (" + h.Name + ")",
			Detail:         detail + "\n" + rule.Origin(),
			Recommendation: rule.Todo,
			Evidence:       []string{r.snapEv(s, rule.Table), r.ruleEv("custom-"+rule.ID, rule.Says(), filepath.ToSlash(filepath.Join(rules.Dir, rule.ID+".json")))},
			Facts:          map[string]string{"check": rule.ID, "rows": fmt.Sprint(hit.Rows)},
		})
	}
}

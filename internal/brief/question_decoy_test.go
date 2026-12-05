package brief_test

import (
	"strings"
	"testing"

	"whitehat/internal/assess"
	"whitehat/internal/brief"
)

// Each kind of decoy finding has its own fixed question.
func TestDecoyQuestions(t *testing.T) {
	want := map[string]string{
		"decoy/here/touched": "Did you change, move or delete these decoy files on here yourself?",
		"decoy/here/list":    "Did you change, move or delete these decoy files on here yourself?",
		"decoy/here/read":    "Did you open these decoy files on here yourself, or with a program you run there (a backup, a sync or a search tool)?",
		"decoy/here/signin":  "Did you try to sign in to the decoy account on here, or enable or change it, yourself?",
	}
	var open []assess.Finding
	var items []brief.Item
	for key := range want {
		open = append(open, finding(key, "high", "title of "+key, "e"))
		items = append(items, item(key, []string{"e"}, op("m1", "unsure", "x")))
	}
	qs, _ := brief.Questions(open, nil, []brief.Briefing{{Items: items}}, 0)
	if len(qs) != len(want) {
		t.Fatalf("questions: %+v", qs)
	}
	for _, q := range qs {
		if q.Ask != want[q.Key] || strings.Contains(q.Ask, "HOST") {
			t.Errorf("%s: %q", q.Key, q.Ask)
		}
	}
}

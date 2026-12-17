// Package score measures how often a local model gives the answer the owner
// gave. It replays the owner's recorded decisions: the finding and the lookups
// that were made then go to the model, and its one-word verdict is compared
// with what the person decided.
//
//   - It reads only the decisions already kept in the environment folder and
//     talks only to the local model. It reaches no host and changes nothing.
//   - A model's reply is read as one JSON object with a verdict out of two
//     words. Anything else counts as "no usable answer"; none of its text is
//     kept or shown.
//   - A score is a number about the past. It decides nothing: which model is
//     asked stays the owner's choice.
package score

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/llm"
	"whitehat/internal/safefile"
)

// Dir is the folder of the environment that keeps the scorecards.
const Dir = "scores"

// Few is the number of examples below which a card says it means little.
const Few = 30

// Ask sends one conversation to one model and returns its reply.
type Ask func(ctx context.Context, model string, turns []llm.Turn) (string, error)

// Row is how one model did.
type Row struct {
	Model    string `json:"model"`
	Agree    int    `json:"agree"`
	Disagree int    `json:"disagree"`
	Unusable int    `json:"unusable"` // no reply, or none that could be read
	// Missed counts the disagreements that matter most: the owner said "I do
	// not expect this" and the model called it expected.
	Missed int `json:"missed"`
	// Alarms counts the others: the owner expects it, the model called it
	// suspicious.
	Alarms int `json:"false_alarms"`
}

// Card is one scoring of some models on the same examples.
type Card struct {
	At       time.Time `json:"at"`
	Examples int       `json:"examples"`
	Rows     []Row     `json:"models"`
}

// Run scores each model on the examples, one after the other.
func Run(ctx context.Context, examples []decide.Example, models []string, ask Ask, now time.Time, progress func(model string, done int)) *Card {
	c := &Card{At: now.UTC(), Examples: len(examples)}
	for _, m := range models {
		row := Row{Model: m}
		for i, e := range examples {
			if ctx.Err() != nil {
				break
			}
			reply, err := ask(ctx, m, []llm.Turn{{Role: "system", Content: e.System}, {Role: "user", Content: e.User}})
			var got struct {
				Verdict string `json:"verdict"`
			}
			switch {
			case err != nil || llm.ParseObject(reply, &got) != nil:
				row.Unusable++
			case got.Verdict != "expected" && got.Verdict != "suspicious":
				row.Unusable++
			case got.Verdict == e.Verdict:
				row.Agree++
			default:
				row.Disagree++
				if e.Verdict == "suspicious" {
					row.Missed++
				} else {
					row.Alarms++
				}
			}
			if progress != nil {
				progress(m, i+1)
			}
		}
		c.Rows = append(c.Rows, row)
	}
	return c
}

// Text is the card in words.
func (c *Card) Text() string {
	var s strings.Builder
	fmt.Fprintf(&s, "Scored on %d of your own decisions, %s.\n", c.Examples, c.At.Format("2006-01-02 15:04 UTC"))
	if c.Examples < Few {
		fmt.Fprintf(&s, "That is few: under %d decisions a difference between models is mostly chance.\n", Few)
	}
	s.WriteString("\n")
	for _, r := range c.Rows {
		pct := 0
		if c.Examples > 0 {
			pct = 100 * r.Agree / c.Examples
		}
		fmt.Fprintf(&s, "%s\n  gave your answer: %d of %d (%d%%)\n  called expected what you did not expect: %d\n  called suspicious what you expect: %d\n  no usable answer: %d\n\n",
			r.Model, r.Agree, c.Examples, pct, r.Missed, r.Alarms, r.Unusable)
	}
	s.WriteString("A score says how a model did on what you already decided. It decides nothing and changes nothing.\n")
	return s.String()
}

// Save writes the card to the environment folder. It holds counts and model
// names only, no rows of an inventory.
func (c *Card) Save(env string) (string, error) {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, c.At.Format("20060102T150405Z")+".json")
	return path, safefile.Write(path, append(b, '\n'), 0o640)
}

package ui

import (
	"fmt"
	"strings"

	"whitehat/internal/incident"
	"whitehat/internal/report"
)

// casePress handles the two presses on an open case: rest is
// "done/<case>/<step>" or "close/<case>". Both write the case file in the
// environment folder and nothing else (see internal/incident). The step must
// be one of the fixed list and the case must exist and be open; the note is
// the person's own words and is cleaned before it is kept.
func (s *Server) casePress(rest, note string, res *report.ActionResult) bool {
	verb, rest, _ := strings.Cut(rest, "/")
	id, step, _ := strings.Cut(rest, "/")
	if !incident.ValidID(id) || (verb != "done" && verb != "close") || (verb == "close" && step != "") {
		return false
	}
	c, err := incident.Find(s.Env, id)
	if err != nil {
		return false
	}
	now := s.now()
	switch verb {
	case "done":
		res.Title = "Mark a step of case " + c.ID
		if c.IsDone(step) {
			res.Output = "That step was already marked. Nothing was changed."
			return true
		}
		if err := c.Mark(step, "you", note, now); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		if err := c.Save(s.Env); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		d, t := c.Progress()
		res.Output = fmt.Sprintf("Marked as done by you: %d of %d steps on %s.\n", d, t, c.Host)
		if next, ok := c.Next(); ok {
			res.Output += "Next: " + c.Words(next.Text, s.Env) + "\n"
		} else {
			res.Output += "Every step is marked. Close the case with a note that says how it ended.\n"
		}
		res.Output += "Only the case file was written. No computer was reached or changed."
	default:
		res.Title = "Close case " + c.ID
		if err := c.Close(note, now); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		if err := c.Save(s.Env); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		d, t := c.Progress()
		res.Output = fmt.Sprintf("Closed the case on %s with %d of %d steps marked. It is kept in the cases folder, with your note.\n", c.Host, d, t) +
			"The same signs will not open it again. A new sign, or a new alert of the live watch, opens a new case."
	}
	return true
}

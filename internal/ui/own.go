package ui

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/wording"
)

// The first part of the section "What whitehat does alone" of the Settings
// page: how much whitehat does on this computer (the row auto_actions: only
// report, fix what the owner presses Fix this on, or also act by itself),
// and a tick box for each other row of charter.OwnRules. Save writes the rows
// the owner changed there, by charter.SetOwnRules, and nothing else; on a
// sealed charter only with the seal's passphrase. "Take care of the safe
// things" ticks the rows the setup program's question offers, and saves.

// ownItem is one tick box.
type ownItem struct {
	Key, What string
	On        bool
	NeedsSafe bool
}

// ownView is how those rows stand.
type ownView struct {
	Acts        string // none, approve or safe
	ActsWhat    string // what safe lets whitehat do
	Items       []ownItem
	Recommended bool // every row the setup program offers is on
	NoTask      bool // whitehat does not start with the computer here, so nothing would act
}

func (s *Server) ownView(ctx context.Context, c *charter.Charter) *ownView {
	v := &ownView{Acts: c.Rules.AutoActions, ActsWhat: charter.OwnRules[0].What}
	if v.Acts == "" {
		v.Acts = charter.OwnRules[0].Unset
	}
	for _, o := range charter.OwnRules[1:] {
		v.Items = append(v.Items, ownItem{Key: o.Key, What: o.What, On: o.IsOn(c.Rules), NeedsSafe: o.NeedsSafe})
	}
	v.Recommended, _ = charter.RecommendedOn(c.Rules)
	if cannot, hourly, known := s.upkeep(ctx); known && cannot == "" {
		v.NoTask = !hourly
	}
	return v
}

// ownPress is Save, or with recommended "Take care of the safe things".
func (s *Server) ownPress(r *http.Request, recommended bool, res *result) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	path := filepath.Join(s.Env, "CHARTER.md")
	c, err := charter.Load(path)
	if err != nil {
		return err
	}
	if c.Seal.Tripped() {
		return fmt.Errorf("the seal on your charter is broken (%s), so nothing was changed. If the change was yours, seal it again first: whitehat seal -env %s", c.Seal.Why(), wording.Arg(s.Env))
	}
	ticked := map[string]bool{}
	for _, k := range r.PostForm["rule"] {
		ticked[k] = true
	}
	on := map[string]bool{}
	for _, o := range charter.OwnRules[1:] {
		on[o.Key] = ticked[o.Key]
	}
	acts := r.PostFormValue("acts")
	if recommended {
		for _, k := range charter.Recommended {
			on[k] = true
		}
		acts = "safe"
	}
	want := charter.Ticks(c.Rules, on, false)
	if acts != "" && acts != c.Rules.AutoActions {
		want["auto_actions"] = acts
	}
	changed, err := charter.SetOwnRules(path, want, "the Settings page", r.PostFormValue("seal"), s.now())
	if after, lerr := charter.Load(path); lerr == nil {
		for _, k := range changed {
			agent.AcceptRule(s.Env, k, after)
		}
		c = after
	}
	switch {
	case err == charter.ErrNeedsPassphrase:
		return fmt.Errorf("your charter is sealed, so type the passphrase of the seal next to the button. Nothing was changed")
	case err != nil && len(changed) > 0:
		return fmt.Errorf("part was saved (%s), and then: %v", strings.Join(changed, ", "), err)
	case err != nil:
		return err
	case len(changed) == 0:
		res.Msg = "Nothing to change."
		return nil
	}
	res.Msg = "Saved."
	if c.Seal.Sealed {
		res.Msg = "Saved, and your charter is sealed again with your passphrase."
	}
	if v := s.ownView(r.Context(), c); v.NoTask && c.Rules.AutoActions == "safe" {
		res.Msg += " whitehat does this once an hour where it starts with the computer, and here it does not yet: press \"Start with this computer\" on the overview."
	}
	return nil
}

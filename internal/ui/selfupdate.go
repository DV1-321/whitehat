package ui

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/fix"
)

// "Keep whitehat up to date by itself", the first part of the section
// "Updates" of the Settings page: one switch, which writes the one row
// self_update of the charter by charter.SetSelfUpdate. It is about whitehat's
// own program only, so it works whatever auto_actions says. On a sealed
// charter it needs the passphrase of the seal, which is kept nowhere.

// selfUpdateView is how that stands.
type selfUpdateView struct {
	On     bool
	Follow bool   // it waits until another computer ran a release for two hours
	Nobody bool   // and there is no such computer
	Cannot string // why whitehat here cannot update itself at all
	NoTask bool   // whitehat does not start with the computer, so nothing would do it
	Sealed bool
	Broken string // why the seal does not hold: nothing can be changed here
}

// upkeep asks the hook Upkeep, at most every updCache. A no is asked again
// after errCache: it is what the person is about to change.
func (s *Server) upkeep(ctx context.Context) (cannot string, hourly, known bool) {
	if s.Upkeep == nil {
		return "", false, false
	}
	s.updMu.Lock()
	defer s.updMu.Unlock()
	age := updCache
	if s.keepCannot != "" || !s.keepHourly {
		age = errCache
	}
	if s.keepAt.IsZero() || s.now().Sub(s.keepAt) >= age {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		s.keepCannot, s.keepHourly, s.keepErr = s.Upkeep(ctx)
		s.keepAt = s.now()
	}
	return s.keepCannot, s.keepHourly, s.keepErr == nil
}

func (s *Server) selfUpdateView(ctx context.Context, c *charter.Charter) *selfUpdateView {
	v := &selfUpdateView{On: c.Rules.SelfUpdate != "off", Follow: c.Rules.SelfUpdate == "follow", Sealed: c.Seal.Sealed}
	if c.Seal.Tripped() {
		v.Broken = c.Seal.Why()
	}
	v.Nobody = v.Follow && c.FollowsNobody(fix.LocalHost(s.Env, c, s.now()))
	if cannot, hourly, known := s.upkeep(ctx); known {
		v.Cannot, v.NoTask = cannot, !hourly
	}
	return v
}

// selfUpdatePress is the switch. On means alone; a charter that says follow
// is on already, and says alone only when there is nobody to follow.
func (s *Server) selfUpdatePress(r *http.Request, on bool, res *result) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	path := filepath.Join(s.Env, "CHARTER.md")
	c, err := charter.Load(path)
	if err != nil {
		return err
	}
	value := "off"
	if on {
		value = "alone"
		if c.Rules.SelfUpdate == "follow" && !c.FollowsNobody(fix.LocalHost(s.Env, c, s.now())) {
			value = "follow"
		}
	}
	if err := charter.SetSelfUpdate(path, value, "the Settings page", r.PostFormValue("seal"), s.now()); err != nil {
		if err == charter.ErrNeedsPassphrase {
			return fmt.Errorf("your charter is sealed, so type the passphrase of the seal next to the button. Nothing was changed")
		}
		return err
	}
	if c, err = charter.Load(path); err != nil {
		return err
	}
	agent.AcceptRule(s.Env, "self_update", c)
	if !on {
		res.Msg = "whitehat no longer updates itself. The overview says when a newer release is published, and \"Update now\" there installs it."
		return nil
	}
	res.Msg = "whitehat keeps itself up to date."
	if v := s.selfUpdateView(r.Context(), c); v.Cannot == "" && v.NoTask {
		res.Msg = "Saved. whitehat does this once an hour where it starts with the computer, and here it does not yet: press \"Start with this computer\" on the overview."
	}
	return nil
}

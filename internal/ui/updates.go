package ui

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// The section "Updates" of the Settings page.
//
// First the page says which package managers and updaters this computer has
// (remediate.Find, through the Updaters hook): it runs none of them to find
// them. Then the owner ticks the ones whitehat may run by itself, or ticks
// "Manage all updates". The ticks are names of charter.Updates in the row
// auto_actions_also, which the page writes by charter.SetAutoAlso as the
// section "What whitehat does alone" does; each form leaves the other's names
// as they were.
//
// "Manage all updates" ticks every name of charter.Updates this whitehat
// knows for this computer's system ("whitehat alone -allow updates" ticks the
// same). A later whitehat that knows a new updater does not tick it for the
// owner: the box then shows unticked until the owner ticks it again.
//
// The updaters of the person's own folder (charter.AsYou) run only as the
// person, from the task "whitehat updates as you". When one is ticked and the
// task is not there, the page registers it for the account the page runs as
// (the UserTask hook) and says so.

// updCache is how long the page keeps what it found on this computer, and
// errCache how long it keeps a failure to look, so that one slow moment does
// not stand for ten minutes.
const (
	updCache = 10 * time.Minute
	errCache = time.Minute
)

func keep(err error) time.Duration {
	if err != nil {
		return errCache
	}
	return updCache
}

// updateItem is one name of charter.Updates, with what was found here for it.
type updateItem struct {
	ID, What string
	On       bool
	You      bool     // runs as the person, from the task "whitehat updates as you"
	Found    []string // the updaters found here that it runs, with where
	Problems []string // why whitehat would not run one of them here
}

// hostUpdaters is what another computer's newest inventory says it has.
type hostUpdaters struct {
	Host, AsOf string
	Found      []remediate.Found
}

// phoneUpdaters is where a phone's apps came from.
type phoneUpdaters struct {
	Host, AsOf string
	Stores     []assess.PhoneStore
}

type updatesView struct {
	Itself    *selfUpdateView
	All       bool         // every name of charter.Updates is ticked
	None      bool         // whitehat can run no updater on this system yet: a Mac
	Items     []updateItem // the names that work on this computer's system
	Elsewhere []updateItem // the names for the other system
	Others    []remediate.Found
	Looked    bool   // whitehat looked on this computer
	Missed    string // why it could not look
	System    string // this computer's system, in words
	Task      string // the state of the task "whitehat updates as you", when it matters
	TaskOK    bool
	Hosts     []hostUpdaters
	Phones    []phoneUpdaters
	Auto      string
	Safe      bool
	Sealed    bool
	Broken    string
	Problem   string
	Env       string
}

// found returns what the Updaters hook found on this computer, at most
// updCache old.
func (s *Server) found(ctx context.Context) ([]remediate.Found, bool, error) {
	if s.Updaters == nil {
		return nil, false, nil
	}
	s.updMu.Lock()
	defer s.updMu.Unlock()
	if !s.updAt.IsZero() && s.now().Sub(s.updAt) < keep(s.updErr) {
		return s.updFound, true, s.updErr
	}
	// The look outlives the request that started it: a reload or a closed tab
	// must not leave a cut-off look in the cache for the next requests.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	s.updFound, s.updErr = s.Updaters(ctx)
	s.updAt = s.now()
	return s.updFound, true, s.updErr
}

// userTask says what is wrong with the task "whitehat updates as you" ("" when
// nothing is) and whether registering it again puts that right, at most
// updCache old; register makes it first.
func (s *Server) userTask(ctx context.Context, register bool) (string, bool, error) {
	if s.UserTask == nil {
		return "", false, fmt.Errorf("this page cannot look for tasks")
	}
	s.updMu.Lock()
	defer s.updMu.Unlock()
	if !register && !s.taskAt.IsZero() && s.now().Sub(s.taskAt) < keep(s.taskErr) {
		return s.taskProblem, s.taskAgain, s.taskErr
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	s.taskProblem, s.taskAgain, s.taskErr = s.UserTask(ctx, register)
	s.taskAt = s.now()
	return s.taskProblem, s.taskAgain, s.taskErr
}

func (s *Server) updatesView(ctx context.Context) *updatesView {
	v := &updatesView{Env: s.Env, System: map[string]string{"windows": "Windows", "linux": "Linux"}[remediate.ThisOS()],
		None: !slices.ContainsFunc(charter.Updates, remediate.ForThisSystem)}
	if v.System == "" {
		v.System = "kind of" // a Mac: "on this kind of computer"
	}
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		v.Problem = err.Error()
		return v
	}
	v.Auto, v.Safe, v.Sealed = c.Rules.AutoActions, c.Rules.AutoActions == "safe", c.Seal.Sealed
	if c.Seal.Tripped() {
		v.Broken = c.Seal.Why()
	}
	v.Itself = s.selfUpdateView(ctx, c)
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}

	found, looked, ferr := s.found(ctx)
	v.Looked = looked && ferr == nil
	if ferr != nil {
		v.Missed = ferr.Error()
	}
	byControl := map[string][]remediate.Found{}
	for _, f := range found {
		if _, ok := f.Managed(remediate.ThisOS()); ok {
			byControl[f.Control] = append(byControl[f.Control], f)
		} else {
			v.Others = append(v.Others, f)
		}
	}

	what := map[string]string{}
	for _, a := range charter.AlsoList {
		what[a.ID] = a.What
	}
	for _, id := range charter.Updates {
		it := updateItem{ID: id, What: what[id], On: on[id], You: charter.AsYou[id]}
		for _, f := range byControl[id] {
			it.Found = append(it.Found, f.Said())
			if f.Problem != "" {
				it.Problems = append(it.Problems, f.Name+": "+f.Problem)
			}
		}
		if remediate.ForThisSystem(id) {
			v.Items = append(v.Items, it)
		} else {
			v.Elsewhere = append(v.Elsewhere, it)
		}
	}
	// "Manage all updates" is ticked while every updater of this system is.
	v.All = len(v.Items) > 0
	for _, it := range v.Items {
		v.All = v.All && it.On
	}

	// The task that runs the updaters of the person's own folder.
	if remediate.ThisOS() == "windows" && s.UserTask != nil {
		ticked := false
		for _, it := range v.Items {
			ticked = ticked || (it.You && it.On)
		}
		if ticked {
			problem, again, err := s.userTask(ctx, false)
			switch {
			case err != nil:
				v.Task = "whitehat could not see whether the task \"" + remediate.UserTaskName + "\" is there: " + err.Error()
			case problem == "":
				v.TaskOK, v.Task = true, "The task \""+remediate.UserTaskName+"\" runs these as you once an hour while you are signed in."
			case again:
				v.Task = "The task \"" + remediate.UserTaskName + "\" " + problem + ". Press Save, and whitehat makes it as it should be; or make it " + remediate.UserTaskHow(s.Env) + "."
			default:
				v.Task = "The task \"" + remediate.UserTaskName + "\" " + problem + "."
			}
		}
	}

	// The others: computers from the record each sends with its inventory,
	// phones from the installers their inventory lists. Their own word.
	local := fix.LocalHost(s.Env, c, s.now())
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(s.Env, "inventory"), s.now())
	names := make([]string, 0, len(snaps))
	for h := range snaps {
		names = append(names, h)
	}
	sort.Strings(names)
	for _, h := range names {
		sn := snaps[h]
		if h == local || sn == nil {
			continue
		}
		asOf := "as of its inventory of " + sn.CollectedAt.UTC().Format("2006-01-02 15:04 UTC")
		switch {
		case sn.Platform == "android":
			if st := assess.PhoneStores(sn); len(st) > 0 {
				v.Phones = append(v.Phones, phoneUpdaters{Host: h, AsOf: asOf, Stores: st})
			}
		case sn.Has(remediate.UpdatersTable):
			if f := remediate.FoundFromRows(sn.Platform, sn.Rows(remediate.UpdatersTable)); len(f) > 0 {
				v.Hosts = append(v.Hosts, hostUpdaters{Host: h, AsOf: asOf, Found: f})
			}
		}
	}
	return v
}

// updatesPress works out the names a press of either form leaves ticked. The
// form "updates" (part=updates) sets the names of charter.Updates that work on
// this computer's system and keeps every other name as it was; "Manage all
// updates" (all=yes) sets every one of those. The form "What whitehat does
// alone" (part=other) sets the names that install no updates. Without part
// the names are the whole row, as older pages sent it.
func updatesPress(part string, posted []string, all bool, current []string) ([]string, error) {
	isUpdate := map[string]bool{}
	for _, u := range charter.Updates {
		isUpdate[u] = true
	}
	var mine func(string) bool
	switch part {
	case "updates":
		mine = func(n string) bool { return isUpdate[n] && remediate.ForThisSystem(n) }
	case "other":
		mine = func(n string) bool { return !isUpdate[n] }
	case "":
		mine = func(string) bool { return true }
	default:
		return nil, fmt.Errorf("no such form")
	}
	want := map[string]bool{}
	for _, n := range current {
		if !mine(n) {
			want[n] = true
		}
	}
	for _, n := range posted {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if !charter.AlsoAllowed[n] {
			return nil, fmt.Errorf("%q cannot be added to what whitehat does alone; only the names on its fixed list can", n)
		}
		if !mine(n) {
			return nil, fmt.Errorf("%q is not a box of this form", n)
		}
		want[n] = true
	}
	if all && part == "updates" {
		for _, u := range charter.Updates {
			if mine(u) {
				want[u] = true
			}
		}
	}
	var out []string
	for _, a := range charter.AlsoList {
		if want[a.ID] {
			out = append(out, a.ID)
		}
	}
	return out, nil
}

// alonePress saves the tick boxes of "Updates" or of "What whitehat does
// alone". The names come from the form and are checked against the fixed
// list here and by charter.SetAutoAlso; on a sealed charter the passphrase
// typed into the form is passed on to it and kept nowhere.
func (s *Server) alonePress(r *http.Request, res *result) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	posted := r.PostForm["also"]
	if len(posted) > len(charter.AlsoList) {
		return fmt.Errorf("that is more names than there are boxes")
	}
	charterPath := filepath.Join(s.Env, "CHARTER.md")
	before, err := charter.Load(charterPath)
	if err != nil {
		return err
	}
	part := r.PostFormValue("part")
	names, err := updatesPress(part, posted, r.PostFormValue("all") == "yes", before.Rules.AutoAlso)
	if err != nil {
		return err
	}
	withTask := part != "other" && remediate.ThisOS() == "windows" && s.UserTask != nil
	if sameNames(names, before.Rules.AutoAlso) {
		// Nothing is written, so no passphrase is checked and nothing is
		// sealed: the page says that, not "Saved".
		res.Msg = "Nothing changed: the boxes were already as you left them."
		if before.Seal.Tripped() {
			res.Msg += " The seal on the charter is broken (" + before.Seal.Why() + "), so whitehat does none of these alone until you seal it again: whitehat seal -env " + wording.Arg(s.Env)
			return nil
		}
		if withTask && youTicked(before) {
			res.Msg += " " + s.ensureUserTask(r.Context())
		}
		return nil
	}
	if err := charter.SetAutoAlso(charterPath, names, "the Settings page", r.PostFormValue("seal"), s.now()); err != nil {
		if err == charter.ErrNeedsPassphrase {
			return fmt.Errorf("your charter is sealed, so type the passphrase of the seal next to Save. Nothing was changed")
		}
		return err
	}
	c, err := charter.Load(charterPath)
	if err != nil {
		return err
	}
	agent.AcceptRule(s.Env, "auto_actions_also", c)
	// What this computer does now: the updaters of its own system, and the
	// rest.
	var upd, other []string
	isUpdate := map[string]bool{}
	for _, u := range charter.Updates {
		isUpdate[u] = true
	}
	here := 0
	for _, u := range charter.Updates {
		if remediate.ForThisSystem(u) {
			here++
		}
	}
	for _, n := range c.Rules.AutoAlso {
		switch {
		case isUpdate[n] && remediate.ForThisSystem(n):
			upd = append(upd, n)
		case !isUpdate[n]:
			other = append(other, n)
		}
	}
	switch {
	case part == "updates" && len(upd) == 0:
		res.Msg = "Saved. whitehat installs no updates by itself now. Tick the ones you want it to manage and press Save."
	case part == "updates" && len(upd) == here:
		res.Msg = "Saved. whitehat manages all updates it knows on this computer: " + strings.Join(upd, ", ") + "."
	case part == "updates":
		res.Msg = "Saved. whitehat may install these updates by itself: " + strings.Join(upd, ", ") + "."
	case part == "other" && len(other) == 0:
		res.Msg = "Saved. whitehat switches none of these protections back on by itself."
	case part == "other":
		res.Msg = "Saved. whitehat may switch these back on by itself: " + strings.Join(other, ", ") + "."
	case len(c.Rules.AutoAlso) == 0:
		res.Msg = "Saved. whitehat does nothing from this list alone."
	default:
		res.Msg = "Saved. whitehat may now do these alone: " + strings.Join(c.Rules.AutoAlso, ", ") + "."
	}
	if c.Seal.Sealed {
		res.Msg += " The charter is sealed again with your passphrase."
	}
	if withTask && youTicked(c) {
		res.Msg += " " + s.ensureUserTask(r.Context())
	}
	return nil
}

// sameNames says whether two lists hold the same names.
func sameNames(a, b []string) bool {
	set := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, n := range l {
			if n = strings.ToLower(strings.TrimSpace(n)); n != "" && n != "none" {
				m[n] = true
			}
		}
		return m
	}
	x, y := set(a), set(b)
	if len(x) != len(y) {
		return false
	}
	for n := range x {
		if !y[n] {
			return false
		}
	}
	return true
}

// youTicked says whether an updater of the person's own folder is ticked for
// this computer's system.
func youTicked(c *charter.Charter) bool {
	for _, n := range c.Rules.AutoAlso {
		if charter.AsYou[n] && remediate.ForThisSystem(n) {
			return true
		}
	}
	return false
}

// ensureUserTask registers the task "whitehat updates as you" when it is not
// there or not as it should be, and says what it did. A task the owner
// disabled, or one of another account, is left as it is.
func (s *Server) ensureUserTask(ctx context.Context) string {
	task := "the task \"" + remediate.UserTaskName + "\""
	problem, again, err := s.userTask(ctx, false)
	switch {
	case err == nil && problem == "":
		return "The task \"" + remediate.UserTaskName + "\" runs scoop and npm as you, once an hour while you are signed in."
	case err == nil && !again:
		return "scoop and npm run only as you, from " + task + ", which " + problem + "."
	}
	if problem, _, err = s.userTask(ctx, true); err == nil && problem != "" {
		err = fmt.Errorf("after it was made, it still %s", problem)
	}
	if err != nil {
		return "scoop and npm run only as you, from " + task + ", and it could not be made: " + err.Error() +
			". It can also be made " + remediate.UserTaskHow(s.Env) + "."
	}
	return "whitehat made the task \"" + remediate.UserTaskName + "\" for your account: it runs scoop and npm as you, without administrator rights, once an hour while you are signed in. Task Scheduler shows it."
}

package ui

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/auth"
	"whitehat/internal/charter"
	"whitehat/internal/pool"
	"whitehat/internal/report"
)

// The Settings page.
//
// Sharing: this is where the page does three things it does nowhere else.
//   - Two typed values reach a command's arguments: the member name and the
//     repository address of "Connect". Each is matched against a strict
//     pattern first (pool.ValidName, pool.ValidURL), and they are handed over
//     as arguments, never through a shell.
//   - git is started, by the fixed "whitehat pool join -url" and "whitehat
//     pool sync -git". git uses the person's own access; whitehat holds none.
//   - One row of CHARTER.md is written: share_decisions, by
//     charter.SetShareDecisions, after the person saw what would be shared
//     and pressed a second time. No other rule can be changed from here.
//
// While sharing is on, the page also shares once a day (AutoPool).

type trustView struct{ Name, Info string }

type keptView struct {
	Kind, Why string
	Held      bool
}

type shareView struct {
	Joined, On, NoGit bool
	Name, Code, Last  string
	Trusted           []trustView
	Offers            []string
	Decisions         []pool.Shared
	Kept              []keptView
	Problem           string
	Whitehat, OS      string
}

type pkRow struct {
	N           int
	Name, Added string
}

type settingsView struct {
	passkeyView
	Version, Output  string
	Failed, Required bool
	Passkeys         []pkRow
	Share            *shareView
	Confirm          *shareView
	Feeds            *report.FeedsAuto
	Env, Data        string
	Model, Second    string
}

// result is what a press on the Settings page did.
type result struct {
	Msg, Output string
	Failed      bool
	Confirm     bool // show what would be shared and ask again
}

func (s *Server) shareView() *shareView {
	v := &shareView{}
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		v.Problem = err.Error()
		return v
	}
	v.On = c.Rules.ShareDecisions == "pool"
	if _, err := exec.LookPath("git"); err != nil {
		v.NoGit = true
	}
	id, err := pool.LoadIdentity(s.Env)
	shared := pool.Repo(s.Env)
	if err != nil || shared == "" {
		return v
	}
	v.Joined, v.Name, v.Code = true, id.Name, pool.Code(id.Public)
	have := map[string]*pool.Bundle{}
	for _, b := range pool.Peers(s.Env) {
		have[b.Member] = b
	}
	for name := range pool.Trusted(s.Env) {
		info := "nothing received yet"
		if b := have[name]; b != nil {
			info = fmt.Sprintf("%d decisions, shared %s", len(b.Decisions), b.At.Format("2006-01-02"))
		}
		v.Trusted = append(v.Trusted, trustView{name, info})
	}
	sort.Slice(v.Trusted, func(i, j int) bool { return v.Trusted[i].Name < v.Trusted[j].Name })
	for _, o := range pool.Offers(s.Env, shared) {
		if o.Code != "" && pool.ValidName(o.Name) {
			v.Offers = append(v.Offers, o.Name) // the code itself is never shown
		}
	}
	if s.PoolBundle == nil {
		return v
	}
	b, kept, err := s.PoolBundle(id)
	if err != nil {
		v.Problem = err.Error()
		return v
	}
	v.Decisions, v.Whitehat, v.OS = b.Decisions, b.Profile.Whitehat, b.Profile.OS
	if v.OS == "" {
		v.OS = "not known yet"
	}
	held := pool.Held(s.Env)
	for _, k := range kept {
		v.Kept = append(v.Kept, keptView{k.Kind, k.Why, held[k.Kind]})
	}
	s.poolMu.Lock()
	v.Last = s.poolNote
	s.poolMu.Unlock()
	return v
}

func (s *Server) settings(w http.ResponseWriter, st *auth.State, res *result) {
	if st == nil {
		var err error
		if st, err = auth.Load(s.Env); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	v := settingsView{passkeyView: s.passkeyView(st, "Settings", ""), Version: report.Version, Required: st.Required(),
		Share: s.shareView(), Feeds: s.feedsView(), Env: s.Env, Data: s.Data, Model: s.Model, Second: s.Second}
	for i, p := range st.Passkeys {
		v.Passkeys = append(v.Passkeys, pkRow{i, p.Name, p.Added.Format("2006-01-02")})
	}
	if res != nil {
		v.Msg, v.Output, v.Failed = res.Msg, res.Output, res.Failed
		if res.Confirm {
			v.Confirm = v.Share
		}
	}
	s.render(w, settingsTmpl, v)
}

// poolRun runs one fixed whitehat pool command, one at a time with the
// page's other commands.
func (s *Server) poolRun(ctx context.Context, args ...string) (string, error) {
	if !s.busy.TryLock() {
		return "", fmt.Errorf("another action is still running. Wait for it to finish, then try again")
	}
	defer s.busy.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, err := s.exec(ctx, args)
	if len(out) > maxOutput {
		out = out[:maxOutput] + "\n... (output cut here)"
	}
	// The command's indented lines are hints for a terminal; the page has
	// its own buttons for those.
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			keep = append(keep, l)
		}
	}
	return strings.TrimSpace(strings.Join(keep, "\n")), err
}

func (s *Server) shareNow(ctx context.Context) (string, error) {
	out, err := s.poolRun(ctx, "pool", "sync", "-git", "-env", s.Env)
	note := "Last shared " + s.now().Format("2006-01-02 15:04 UTC") + "."
	if err != nil {
		note = "The last try, " + s.now().Format("2006-01-02 15:04 UTC") + ", did not work."
	}
	s.poolMu.Lock()
	s.poolAt, s.poolNote = s.now(), note
	s.poolMu.Unlock()
	return out, err
}

// AutoPool shares once a day while the page runs and sharing is on. It reads
// the charter each time, so switching sharing off stops it at once.
func (s *Server) AutoPool(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(poolPoll):
		}
		s.poolMu.Lock()
		due := s.poolAt.IsZero() || s.now().Sub(s.poolAt) >= 24*time.Hour
		s.poolMu.Unlock()
		if !due {
			continue
		}
		c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
		if err != nil || c.Rules.ShareDecisions != "pool" || !pool.IsClone(pool.Repo(s.Env)) {
			continue
		}
		if _, err := pool.LoadIdentity(s.Env); err != nil {
			continue
		}
		s.shareNow(ctx)
	}
}

// poolPoll is how often AutoPool looks at the clock and the charter.
var poolPoll = time.Minute

func (s *Server) settingsPress(w http.ResponseWriter, r *http.Request, what string) {
	res := &result{}
	fail := func(err error) {
		res.Msg, res.Failed = err.Error(), true
	}
	charterPath := filepath.Join(s.Env, "CHARTER.md")
	switch {
	case what == "passphrase":
		st, _ := auth.Load(s.Env)
		was := st != nil && st.Required()
		p, err := newPassphrase(r)
		if err == nil {
			err = auth.SetPassphrase(s.Env, p)
		}
		if err != nil {
			fail(err)
			break
		}
		res.Msg = "The passphrase is set. The page asks for it from now on."
		if !was { // this browser just set it up: it stays signed in
			s.signIn(w)
		}
	case what == "passphrase/remove":
		if err := auth.RemovePassphrase(s.Env); err != nil {
			fail(err)
			break
		}
		res.Msg = "The passphrase is removed. Your passkeys still sign you in."
	case what == "passkey/add":
		st, _ := auth.Load(s.Env)
		was := st != nil && st.Required()
		if err := s.addPasskey(r); err != nil {
			fail(err)
			break
		}
		res.Msg = "The passkey is added."
		if !was {
			s.signIn(w)
		}
	case what == "passkey/remove":
		n, err := strconv.Atoi(r.PostFormValue("n"))
		if err == nil {
			err = auth.RemovePasskey(s.Env, n)
		}
		if err != nil {
			fail(err)
			break
		}
		res.Msg = "The passkey is removed."
	case what == "signin/off":
		if r.PostFormValue("sure") != "yes" {
			fail(fmt.Errorf("tick the box to switch sign-in off"))
			break
		}
		if err := auth.Skip(s.Env); err != nil {
			fail(err)
			break
		}
		s.signOutAll()
		res.Msg = "Sign-in is off. The page opens without it."
	case strings.HasPrefix(what, "feeds/"):
		minutes, err := strconv.Atoi(strings.TrimPrefix(what, "feeds/"))
		if err == nil {
			err = s.setFeedsEvery(minutes)
		}
		if err != nil {
			fail(err)
			break
		}
		res.Msg = "Threat data is now updated every " + feedLabel(minutes) + " while this page runs."
	case what == "share/join":
		name, url := strings.TrimSpace(r.PostFormValue("name")), strings.TrimSpace(r.PostFormValue("url"))
		switch {
		case !pool.ValidName(name):
			fail(fmt.Errorf("a name is lowercase letters, digits and dashes, at most 32"))
		case !pool.ValidURL(url):
			fail(fmt.Errorf("that is not a repository address whitehat accepts: use https://host/path, ssh://host/path or user@host:path"))
		default:
			out, err := s.poolRun(r.Context(), "pool", "join", "-env", s.Env, "-name", name, "-url", url)
			res.Output = out
			if err != nil {
				res.Msg, res.Failed = "Connecting did not work.", true
				if strings.TrimSpace(out) == "" {
					res.Output = err.Error()
				}
				break
			}
			res.Msg, res.Output = "Connected as "+name+". Nothing is shared until you switch it on below.", ""
		}
	case what == "share/set":
		if r.PostFormValue("on") == "yes" {
			c, err := charter.Load(charterPath)
			switch {
			case err != nil:
				fail(err)
			case c.Rules.ShareDecisions == "pool":
				res.Msg = "Sharing is already on."
			default:
				if _, err := pool.LoadIdentity(s.Env); err != nil || pool.Repo(s.Env) == "" {
					fail(fmt.Errorf("connect to a group first"))
					break
				}
				res.Confirm = true
				res.Msg = "Nothing is shared yet. Read the list, then confirm."
			}
			break
		}
		if err := charter.SetShareDecisions(charterPath, false, s.now()); err != nil {
			fail(err)
			break
		}
		s.acceptShare(charterPath)
		res.Msg = "Sharing is off. What you shared before stays in the group's repository until someone removes it there."
	case what == "share/on":
		if r.PostFormValue("confirm") != "yes" {
			fail(fmt.Errorf("that needs the confirmation"))
			break
		}
		if _, err := pool.LoadIdentity(s.Env); err != nil || pool.Repo(s.Env) == "" {
			fail(fmt.Errorf("connect to a group first"))
			break
		}
		if err := charter.SetShareDecisions(charterPath, true, s.now()); err != nil {
			fail(err)
			break
		}
		s.acceptShare(charterPath)
		out, err := s.shareNow(r.Context())
		res.Output = out
		if err != nil {
			res.Msg, res.Failed = "Sharing is on, but the first try did not work. Share now tries again.", true
			if strings.TrimSpace(out) == "" {
				res.Output = err.Error()
			}
			break
		}
		res.Msg = "Sharing is on."
	case what == "share/sync":
		out, err := s.shareNow(r.Context())
		res.Output, res.Msg = out, "Shared."
		if err != nil {
			res.Msg, res.Failed = "Sharing did not work.", true
			if strings.TrimSpace(out) == "" {
				res.Output = err.Error()
			}
		}
	case what == "share/trust":
		name := r.PostFormValue("name")
		shared := pool.Repo(s.Env)
		if !pool.ValidName(name) || shared == "" {
			fail(fmt.Errorf("no such member"))
			break
		}
		if err := pool.TrustByCode(s.Env, shared, name, strings.TrimSpace(r.PostFormValue("code"))); err != nil {
			fail(err)
			break
		}
		pool.Receive(s.Env, shared)
		res.Msg = name + "'s answers now count. They inform you and the model; they decide nothing here."
	case what == "share/forget":
		name := r.PostFormValue("name")
		if ok, err := pool.Distrust(s.Env, name); err != nil {
			fail(err)
		} else if !ok {
			fail(fmt.Errorf("no such member"))
		} else {
			res.Msg = name + " is no longer trusted; what was kept of theirs is removed."
		}
	case what == "share/hold":
		kind, release := r.PostFormValue("kind"), r.PostFormValue("release") == "yes"
		if err := pool.Hold(s.Env, kind, !release); err != nil {
			fail(err)
			break
		}
		if release {
			res.Msg = kind + " is shared again from the next time."
		} else {
			res.Msg = kind + " stays here from the next time. Copies others already fetched are not taken back."
		}
	default:
		http.NotFound(w, r)
		return
	}
	s.settings(w, nil, res)
}

// acceptShare tells the agent's record of the charter (internal/agent) that
// the sharing rule is as the person just set it here, with their two presses.
// No other rule is touched: a change to another rule is still reported.
func (s *Server) acceptShare(charterPath string) {
	if c, err := charter.Load(charterPath); err == nil {
		agent.AcceptRule(s.Env, "share_decisions", c)
	}
}

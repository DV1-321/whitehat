package ui

import (
	"context"
	"fmt"
	"html/template"
	"net"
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
	"whitehat/internal/llm"
	"whitehat/internal/notify"
	"whitehat/internal/pool"
	"whitehat/internal/qr"
	"whitehat/internal/report"
	"whitehat/internal/view"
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
//     and pressed a second time.
//
// While sharing is on, the page also shares once a day (AutoPool).
//
// What whitehat does alone: the page writes a third row, auto_actions_also,
// by charter.SetAutoAlso, when the person saves the tick boxes. Only names of
// its fixed list are taken, only while the person's own row auto_actions says
// safe, and on a sealed charter only with the seal's passphrase.
//
// whitehat itself: the page writes a fourth row, self_update, by
// charter.SetSelfUpdate, when the person presses that switch; on a sealed
// charter only with the seal's passphrase (selfupdate.go).
//
// Messages: the page makes the address messages go to (internal/notify), and
// writes the one other row of CHARTER.md it may write: notifications, by
// charter.SetNotifications, when the person presses the switch. The page then
// sends the test message itself: fixed words, to the address just made. The
// only typed values are a server's address (notify.NewAddress checks it and
// adds the topic) and a label (notify.ValidLabel).
//
// No other rule of the charter can be changed from here.

// Codes for the phone's camera: the page draws a QR code (internal/qr) for
// two fixed store links, for the address messages go to, and for the link of
// the phone view while "whitehat view" runs. A code holds what the page
// shows beside it in letters and nothing more; the last two are secrets, as
// their text on this page is.

// The apps in Google Play. An iPhone finds them by name in the App Store.
const (
	ntfyApp      = "https://play.google.com/store/apps/details?id=io.heckel.ntfy"
	tailscaleApp = "https://play.google.com/store/apps/details?id=com.tailscale.ipn"
)

// code draws text as a QR code, or nothing when it does not fit one.
func code(text, label string) template.HTML {
	c, err := qr.Encode(text)
	if err != nil {
		return ""
	}
	return template.HTML(c.SVG(176, label))
}

// phoneView is the section about reading the overview on a phone.
type phoneView struct {
	Allowed, Running bool
	Link             string
	AppQR, LinkQR    template.HTML
}

func (s *Server) phoneView() *phoneView {
	v := &phoneView{AppQR: code(tailscaleApp, "Code for the Tailscale app in Google Play")}
	if c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md")); err == nil {
		v.Allowed = c.Rules.RemoteView == "tailnet"
	}
	host, link, ok := view.Serving(s.Env)
	if !ok || !v.Allowed {
		return v
	}
	// The note can be left over from a view that was stopped hard.
	conn, err := net.DialTimeout("tcp4", host, 500*time.Millisecond)
	if err != nil {
		return v
	}
	conn.Close()
	v.Running, v.Link, v.LinkQR = true, link, code(link, "Code for the link of the overview")
	return v
}

type notifyView struct {
	AppQR, TopicQR       template.HTML
	On, Set, Split       bool
	Address              string // whole, when it is not server/topic
	Server, Topic, Label string
	OtherServer          bool
	Last, Problem        string
}

func (s *Server) notifyView() *notifyView {
	v := &notifyView{}
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		v.Problem = err.Error()
		return v
	}
	v.On = c.Rules.Notifications == "urgent"
	t, ok := notify.Load(s.Env)
	if !ok {
		return v
	}
	v.Set, v.Address, v.Label = true, t.URL, t.Label
	v.Server, v.Topic, v.Split = notify.Parts(t.URL)
	v.OtherServer = v.Server != notify.DefaultServer
	if v.Split && strings.HasPrefix(v.Server, "https://") {
		// The link the ntfy app for Android opens to subscribe.
		v.AppQR = code(ntfyApp, "Code for the ntfy app in Google Play")
		v.TopicQR = code("ntfy://"+strings.TrimPrefix(v.Server, "https://")+"/"+v.Topic, "Code that subscribes the ntfy app to your topic")
	}
	if l, ok := notify.LastSent(s.Env); ok {
		how := "went through"
		if !l.OK {
			how = "failed: " + l.Note
		}
		v.Last = fmt.Sprintf("The last message (%s, %s) %s.", l.Kind, l.At.UTC().Format("2006-01-02 15:04 UTC"), how)
	}
	return v
}

// notifyPress does what one button of the Messages section asks.
func (s *Server) notifyPress(r *http.Request, what string, res *result) error {
	charterPath := filepath.Join(s.Env, "CHARTER.md")
	rule := func(on bool) error {
		if err := charter.SetNotifications(charterPath, on, "the Settings page", s.now()); err != nil {
			return err
		}
		if c, err := charter.Load(charterPath); err == nil {
			agent.AcceptRule(s.Env, "notifications", c)
		}
		return nil
	}
	test := func() error {
		if err := notify.Send(r.Context(), s.Env, notify.Test, 0, s.now(), s.NotifyClient); err != nil {
			return fmt.Errorf("the test message was not sent: %v", err)
		}
		return nil
	}
	switch what {
	case "notify/setup":
		if _, ok := notify.Load(s.Env); ok {
			return fmt.Errorf("an address is already set. Forget it first to make a new one")
		}
		label := strings.TrimSpace(r.PostFormValue("label"))
		if !notify.ValidLabel(label) {
			return fmt.Errorf("the name may hold lower-case letters, digits, dot, dash and underscore, at most 31 characters")
		}
		address, err := notify.NewAddress(strings.TrimSpace(r.PostFormValue("server")))
		if err != nil {
			return err
		}
		if err := notify.Set(s.Env, notify.To{URL: address, Label: label}); err != nil {
			return err
		}
		res.Msg = "An address is made. Nothing is sent yet: subscribe on your phone, then switch messages on below."
	case "notify/on":
		if _, ok := notify.Load(s.Env); !ok {
			return fmt.Errorf("make an address first")
		}
		if err := rule(true); err != nil {
			return err
		}
		if err := test(); err != nil {
			res.Msg, res.Failed = "Messages are on, but "+err.Error()+". Send a test tries again.", true
			return nil
		}
		res.Msg = "Messages are on, and a test was sent. If it did not reach your phone, the topic there is not the one shown here."
	case "notify/test":
		if c, err := charter.Load(charterPath); err != nil {
			return err
		} else if c.Rules.Notifications != "urgent" {
			return fmt.Errorf("messages are off, so nothing is sent, not even a test")
		}
		if err := test(); err != nil {
			return err
		}
		res.Msg = "A test was sent."
	case "notify/off":
		if err := rule(false); err != nil {
			return err
		}
		res.Msg = "Messages are off. The address is kept, so switching on again needs nothing on the phone."
	case "notify/forget":
		if err := notify.Clear(s.Env); err != nil {
			return err
		}
		if err := rule(false); err != nil {
			return err
		}
		res.Msg = "The address is forgotten and messages are off. You can remove the topic in the phone's app."
	default:
		return errNoSuchPress
	}
	return nil
}

var errNoSuchPress = fmt.Errorf("no such button")

type aloneItem struct {
	ID, What string
	On       bool
}

// aloneView is the section "What whitehat does alone": one tick box for each
// name of charter.AlsoList that installs no updates. The updaters have the
// section "Updates" (updates.go).
type aloneView struct {
	Items   []aloneItem
	Auto    string // the owner's row auto_actions
	Safe    bool   // it says safe, so the boxes can be saved
	Sealed  bool   // saving needs the passphrase of the seal
	Broken  string // why the seal does not hold
	Problem string
	Env     string // the environment folder, for the commands the page shows
	Own     *ownView
}

func (s *Server) aloneView(ctx context.Context) *aloneView {
	v := &aloneView{Env: s.Env}
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		v.Problem = err.Error()
		return v
	}
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	isUpdate := map[string]bool{}
	for _, u := range charter.Updates {
		isUpdate[u] = true
	}
	for _, a := range charter.AlsoList {
		if !isUpdate[a.ID] {
			v.Items = append(v.Items, aloneItem{a.ID, a.What, on[a.ID]})
		}
	}
	v.Auto, v.Safe = c.Rules.AutoActions, c.Rules.AutoActions == "safe"
	v.Own = s.ownView(ctx, c)
	v.Sealed = c.Seal.Sealed
	if c.Seal.Tripped() {
		v.Broken = c.Seal.Why()
	}
	return v
}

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
	Dev              bool // developer mode: the technical parts show
	Passkeys         []pkRow
	Share            *shareView
	Notify           *notifyView
	Alone            *aloneView
	Updates          *updatesView
	Phone            *phoneView
	Confirm          *shareView
	Feeds            *report.FeedsAuto
	Env, Data        string
	Model, Second    string
	ModelWhere       string
	CloudOff         string // a service on the internet the charter does not name yet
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

// cloudOff names the services on the internet in this page's model list
// that the charter's cloud_models rule does not name yet; "" when none.
func (s *Server) cloudOff() string {
	var c *charter.Charter
	if got, err := charter.Load(filepath.Join(s.Env, "CHARTER.md")); err == nil {
		c = got
	}
	var off []string
	for _, o := range llm.Chain(s.Ollama, s.Model) {
		if p, ok := llm.ProviderFor(o.Host); ok && (c == nil || !c.Rules.AllowsCloud(p.Name)) {
			off = append(off, p.Name)
		}
	}
	return strings.Join(off, " and ")
}

// modelName is the first model in this page's model list.
func (s *Server) modelName() string {
	if c := llm.Chain(s.Ollama, s.Model); len(c) > 0 {
		return c[0].Model
	}
	return s.Model
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request, st *auth.State, res *result) {
	if st == nil {
		var err error
		if st, err = auth.Load(s.Env); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	v := settingsView{passkeyView: s.passkeyView(st, "Settings", ""), Version: report.Version, Required: st.Required(), Dev: s.dev(r),
		Share: s.shareView(), Notify: s.notifyView(), Alone: s.aloneView(r.Context()), Updates: s.updatesView(r.Context()), Phone: s.phoneView(), Feeds: s.feedsView(), Env: s.Env, Data: s.Data, Model: s.Model, Second: s.Second, ModelWhere: s.ModelWhere, CloudOff: s.cloudOff()}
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
	// Sharing is not cut off because the tab was closed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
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
	at := s.now()
	if err != nil { // try again in an hour, not in a day
		at = at.Add(-23 * time.Hour)
	}
	s.poolMu.Lock()
	s.poolAt, s.poolNote = at, note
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
		p, err := newPassphrase(r)
		if err == nil {
			err = auth.SetPassphrase(s.Env, p)
		}
		if err != nil {
			fail(err)
			break
		}
		res.Msg = "The passphrase is set. The page asks for it from now on."
		// This browser stays signed in. Every other one is signed out: a
		// passphrase is often changed because someone else saw it.
		s.signOutAll()
		s.signIn(w)
	case what == "passphrase/remove":
		if err := auth.RemovePassphrase(s.Env); err != nil {
			fail(err)
			break
		}
		s.signOutAll()
		s.signIn(w)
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
		s.signOutAll()
		s.signIn(w)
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
	case what == "own/set" || what == "own/recommended":
		if err := s.ownPress(r, what == "own/recommended", res); err != nil {
			fail(err)
		}
	case what == "alone/set":
		if err := s.alonePress(r, res); err != nil {
			fail(err)
		}
	case what == "itself/on" || what == "itself/off":
		if err := s.selfUpdatePress(r, what == "itself/on", res); err != nil {
			fail(err)
		}
	case strings.HasPrefix(what, "notify/"):
		if err := s.notifyPress(r, what, res); err == errNoSuchPress {
			http.NotFound(w, r)
			return
		} else if err != nil {
			fail(err)
		}
	default:
		http.NotFound(w, r)
		return
	}
	s.settings(w, r, nil, res)
}

// acceptShare tells the agent's record of the charter (internal/agent) that
// the sharing rule is as the person just set it here, with their two presses.
// No other rule is touched: a change to another rule is still reported.
func (s *Server) acceptShare(charterPath string) {
	if c, err := charter.Load(charterPath); err == nil {
		agent.AcceptRule(s.Env, "share_decisions", c)
	}
}

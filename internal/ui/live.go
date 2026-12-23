package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"

	"whitehat/internal/decide"
	"whitehat/internal/isolate"
	"whitehat/internal/progress"
	"whitehat/internal/recheck"
	"whitehat/internal/report"
)

// The overview follows a running fix without being loaded again as a whole.
// Loading the page anew every few seconds made it jump back to the top and
// close what was open, and it was a chain: one answer without the reload in
// it, and the page stood still until it was reloaded by hand. A fix started
// by whitehat itself, not by a press on this page, was never seen at all.
//
// So the page carries one script of its own, served from here and from
// nowhere else. It asks /live every few seconds, puts the bar it is given in
// place of the one it shows, and loads the page anew only when something
// else on it has changed: a fix began or ended, there is a new assessment.

// livePolicy is the content policy of the overview: its own script, which
// may ask this server and nobody else.
const livePolicy = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// liveScript is served as /live.js. It holds no data: what it shows comes
// from /live, made by the same templates as the page.
const liveScript = `(function () {
  'use strict';
  var me = document.currentScript;
  if (!me || !window.fetch) { return; }
  var url = new URL('live', me.src).href;
  var stamp = me.getAttribute('data-stamp') || '';
  var quiet = me.getAttribute('data-quiet') === '1';
  var last = '', due = false, timer = 0, asking = false, stopped = false;

  // Somebody typing a note is not interrupted; the page follows once they
  // have left the field.
  function typing() {
    var a = document.activeElement;
    return !!a && (a.tagName === 'TEXTAREA' || (a.tagName === 'INPUT' && /^(text|password|search)$/.test(a.type))) && a.value !== '';
  }
  function anew() {
    if (quiet || typing()) { due = true; return; }
    stopped = true;
    location.reload();
  }
  function put(html) {
    var old = document.getElementById('fixing');
    if (!old || !html || html === last) { return; }
    last = html;
    var t = document.createElement('template');
    t.innerHTML = html;
    var fresh = t.content.firstElementChild;
    if (!fresh) { return; }
    var was = old.querySelector('details'), now = fresh.querySelector('details');
    if (was && now && was.open) {
      now.open = true;
    }
    var top = was && was.querySelector('pre') ? was.querySelector('pre').scrollTop : 0;
    old.replaceWith(fresh);
    if (top && now && now.querySelector('pre')) { now.querySelector('pre').scrollTop = top; }
  }
  function pause() {
    var c = document.getElementById('fixing');
    return c && c.getAttribute('data-running') === '1' ? 2000 : 5000;
  }
  function next() {
    clearTimeout(timer);
    if (!stopped) { timer = setTimeout(ask, pause()); }
  }
  function ask() {
    if (asking || stopped) { return; }
    asking = true;
    fetch(url, { cache: 'no-store', credentials: 'same-origin' }).then(function (r) {
      if (r.status === 401) { stopped = true; location.reload(); return null; } // the sign-in has ended
      if (r.status === 403 || r.status === 404) { stopped = true; return null; } // not this page's server any more
      return r.ok ? r.json() : null;
    }).then(function (v) {
      if (!v) { return; }
      if (v.stamp !== stamp) { anew(); return; }
      put(v.card);
    }).catch(function () {
      // The page's program is being replaced by an update, or was closed:
      // asking again is all there is to do.
    }).then(function () { asking = false; next(); });
  }
  document.addEventListener('visibilitychange', function () { if (!document.hidden) { ask(); } });
  document.addEventListener('focusout', function () { if (due && !quiet) { setTimeout(function () { if (!typing()) { anew(); } }, 300); } });
  next();
})();
`

// stamp names what the overview shows that can change without a press on
// it. The page carries the one it was made with; /live gives the one of the
// moment.
func (s *Server) stamp() string {
	now := s.now()
	h := sha256.New()
	fmt.Fprintln(h, report.Version, s.updating())
	if n, ok := progress.Load(s.Env); ok && n.Shows(now) {
		fmt.Fprintln(h, "fix", n.Started.UnixNano(), n.Key, n.Running(now), n.Stopped(now), n.Ended.UnixNano(), waitedLong(n, now))
	}
	if st, ok := recheck.Load(s.Env); ok && (st.Running(now) || st.Recent(now)) {
		fmt.Fprintln(h, "check", st.Running(now), st.Text())
	}
	// A new assessment is a new findings file.
	fmt.Fprintln(h, newestChange(filepath.Join(s.Env, "reports", "*-findings.json")).UnixNano())
	fmt.Fprintln(h, isolate.Load(s.Env).Active, len(decide.Waiting(s.Env)))
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// live answers the page's script: the stamp of the moment and, while the
// page shows a fix, its card as the page itself would draw it now.
func (s *Server) live(w http.ResponseWriter) {
	v := struct {
		Stamp string `json:"stamp"`
		Card  string `json:"card,omitempty"`
	}{Stamp: s.stamp()}
	if n, ok := progress.Load(s.Env); ok && n.Shows(s.now()) {
		if b, err := report.ProgressHTML(progressView(n, s.now())); err == nil {
			// The card's own button gets the key that the page's links carry.
			b = linkRe.ReplaceAll(report.LocalTimes(b, s.Zone), []byte("${1}"+s.pre()+"/"))
			v.Card = string(b)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// fixing reports whether a fix runs now: the page is then being watched, and
// its questions keep the sign-in alive as its reloads did.
func (s *Server) fixing() bool {
	n, ok := progress.Load(s.Env)
	return ok && n.Running(s.now())
}

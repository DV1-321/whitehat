package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
)

// A browser sends a cookie to every port of a computer's name, so a cookie
// alone would let any other program listening on this computer collect it
// from a visit and then press this page's buttons. Two things stop that:
//
//   - every address of the page carries a key in its path, and no request
//     without it is served. The key comes with the address "whitehat ui"
//     printed and is in no cookie;
//   - the cookies are limited to that path, so the browser does not send them
//     to another port unless the request there names the key too.
//
// Both the key and the cookie's value are made from the session's token and
// neither gives the other, nor the token.

func derive(what, token string) string {
	sum := sha256.Sum256([]byte("whitehat " + what + "\n" + token))
	return hex.EncodeToString(sum[:16])
}

// pass is the value of the session's cookie.
func (s *Server) pass() string { return derive("cookie", s.Token) }

// pre is what every path of the page starts with.
func (s *Server) pre() string { return "/k/" + derive("page", s.Token) }

// unkey takes the key off a path. ok is false when the path does not carry it.
func (s *Server) unkey(path string) (rest string, ok bool) {
	pre := s.pre()
	if len(path) <= len(pre) || path[len(pre)] != '/' {
		return "", false
	}
	return path[len(pre):], same(path[:len(pre)], pre)
}

// linkRe finds the page's own links, which all start at "/". Text that came
// from anywhere else is escaped by the templates and cannot look like one.
var linkRe = regexp.MustCompile(`((?:href|action|formaction|src)="|;url=)/`)

// keyed puts the key into every link, redirect and refresh a handler writes,
// so the handlers and templates keep their plain paths.
type keyed struct {
	http.ResponseWriter
	pre   string
	code  int
	wrote bool
	page  *bytes.Buffer // a page being held back until it is complete
	dev   bool          // this browser asked for developer mode (see viewCookie)
}

func (k *keyed) WriteHeader(code int) {
	if k.wrote {
		return
	}
	k.wrote = true
	h := k.Header()
	if l := h.Get("Location"); strings.HasPrefix(l, "/") {
		h.Set("Location", k.pre+l)
	}
	if v := h.Get("Refresh"); v != "" {
		h.Set("Refresh", strings.Replace(v, ";url=/", ";url="+k.pre+"/", 1))
	}
	if strings.HasPrefix(h.Get("Content-Type"), "text/html") {
		h.Del("Content-Length")
		k.code, k.page = code, &bytes.Buffer{}
		return
	}
	k.ResponseWriter.WriteHeader(code)
}

func (k *keyed) Write(b []byte) (int, error) {
	if !k.wrote {
		if k.Header().Get("Content-Type") == "" {
			k.Header().Set("Content-Type", http.DetectContentType(b))
		}
		k.WriteHeader(http.StatusOK)
	}
	if k.page != nil {
		return k.page.Write(b)
	}
	return k.ResponseWriter.Write(b)
}

// done sends a page that was held back.
func (k *keyed) done() {
	if k.page == nil {
		return
	}
	k.ResponseWriter.WriteHeader(k.code)
	k.ResponseWriter.Write(linkRe.ReplaceAll(k.page.Bytes(), []byte("${1}"+k.pre+"/")))
}

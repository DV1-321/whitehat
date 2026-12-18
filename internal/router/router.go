// Package router keeps what whitehat last read from the home router: whether
// it lets programs at home open ports to the internet (UPnP), and which ports
// it forwards from the internet to computers at home (internal/upnp).
//
// The agent's round reads the router once a day, from the computer whitehat
// runs on, and keeps the answer in router/router.json of the environment
// folder; the assessment turns it into findings. Reading changes nothing on
// the router. Closing a forward is a fix a person presses (internal/fix).
package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/safefile"
	"whitehat/internal/upnp"
)

const (
	// Dir is the folder of the environment the reading is kept in.
	Dir = "router"
	// FileName is the reading, in Dir.
	FileName = "router.json"
	// Every is how often the round reads the router.
	Every = 23 * time.Hour
	// Stale is the age after which the assessment no longer takes a reading
	// as how the router is now.
	Stale = 3 * 24 * time.Hour
	// most is the largest reading file read back: 256 forwards fit many times.
	most = 1 << 20
)

// Reading is one look at the router.
type Reading struct {
	At time.Time `json:"at"`
	// Host is the charter host that read it, the computer whitehat runs on;
	// "" when that was not known.
	Host string `json:"host,omitempty"`
	// UPnP says whether a router answered and offers its list of forwards.
	// False with no Problem is the usual answer: UPnP is off.
	UPnP bool `json:"upnp"`
	// Name is what the router calls itself, cleaned.
	Name string `json:"name,omitempty"`
	// Location is where its description was read.
	Location string         `json:"location,omitempty"`
	Forwards []upnp.Forward `json:"forwards,omitempty"`
	Skipped  int            `json:"skipped,omitempty"` // entries it could not read
	Problem  string         `json:"problem,omitempty"` // why the list could not be read, whole or in part
	File     string         `json:"-"`                 // where it was loaded from
	SHA256   string         `json:"-"`                 // of the file as loaded
}

// Discover is upnp.Discover; tests replace it.
var Discover = func(ctx context.Context) (Router, error) {
	r, err := upnp.Discover(ctx, upnp.Options{})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Router is what this package needs of the router: its list, and the one
// forward it is asked to close or put back.
type Router interface {
	Forwards(ctx context.Context) ([]upnp.Forward, int, error)
	Close(ctx context.Context, f upnp.Forward) error
	Reopen(ctx context.Context, f upnp.Forward) error
	Label() (name, location string)
}

// Read asks the router for its list. It changes nothing on the router.
func Read(ctx context.Context, host string, now time.Time) Reading {
	r := Reading{At: now.UTC(), Host: host}
	rt, err := Discover(ctx)
	switch {
	case errors.Is(err, upnp.ErrNoRouter):
		return r
	case err != nil:
		r.Problem = feeds.Clean(err.Error())
		return r
	}
	r.UPnP = true
	r.Name, r.Location = rt.Label()
	r.Forwards, r.Skipped, err = rt.Forwards(ctx)
	if err != nil {
		r.Problem = feeds.Clean(err.Error())
	}
	return r
}

// Save keeps the reading in env.
func Save(env string, r Reading) error {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, FileName), append(b, '\n'), 0o640)
}

// Load reads the kept reading back. Every text in it is cleaned again: the
// file is in a folder others may be able to write to.
func Load(env string) (Reading, bool) {
	path := filepath.Join(env, Dir, FileName)
	b, err := safefile.Read(path, most)
	if err != nil {
		return Reading{}, false
	}
	var r Reading
	if json.Unmarshal(b, &r) != nil || r.At.IsZero() {
		return Reading{}, false
	}
	r.Host, r.Name, r.Location, r.Problem = clean(r.Host), clean(r.Name), clean(r.Location), clean(r.Problem)
	for i := range r.Forwards {
		f := &r.Forwards[i]
		f.RemoteHost, f.Protocol, f.InternalClient, f.Description = clean(f.RemoteHost), strings.ToUpper(clean(f.Protocol)), clean(f.InternalClient), clean(f.Description)
	}
	sum := sha256.Sum256(b)
	r.File, r.SHA256 = filepath.ToSlash(filepath.Join(Dir, FileName)), hex.EncodeToString(sum[:])
	return r, true
}

// Due says whether the round should read the router again, and why.
func Due(env string, now time.Time) (bool, string) {
	r, ok := Load(env)
	switch {
	case !ok:
		return true, "the home router has not been asked yet which ports it opens to the internet"
	case now.Sub(r.At) >= Every:
		return true, "the home router was last asked on " + r.At.UTC().Format("2006-01-02 15:04 UTC")
	}
	return false, ""
}

// Changed says whether b says something else about the router than a: UPnP
// on or off, or another list of forwards.
func Changed(a, b Reading) bool {
	if a.UPnP != b.UPnP || len(a.Forwards) != len(b.Forwards) {
		return true
	}
	for _, f := range b.Forwards {
		found := false
		for _, g := range a.Forwards {
			if g.Same(f) && g.InternalClient == f.InternalClient && g.InternalPort == f.InternalPort && g.Enabled == f.Enabled {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// Find returns the router's forwards that the key protocol/port names, as it
// lists them now.
func Find(list []upnp.Forward, protocol string, port int) []upnp.Forward {
	var out []upnp.Forward
	for _, f := range list {
		if strings.EqualFold(f.Protocol, protocol) && f.ExternalPort == port {
			out = append(out, f)
		}
	}
	return out
}

// clean makes a text from the file safe to show, and at most 200 characters.
func clean(s string) string {
	s = feeds.Clean(s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

package router

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"whitehat/internal/safefile"
	"whitehat/internal/upnp"
)

// ClosedName is whitehat's note, in Dir, of the forwards it asked the router
// to remove and has not put back since. The fix writes it after each forward
// the router removes and Undo after each one the router takes back, so that
// it says what is still to put back even when either stopped part-way.
const ClosedName = "closed.json"

// mostClosed is the most forwards the note keeps under one key.
const mostClosed = 256

// closedNote is the file: the forwards under the key a fix names them by,
// protocol/port on the internet side ("tcp/3389").
type closedNote struct {
	Closed map[string][]upnp.Forward `json:"closed"`
}

// closedMu keeps two presses in one program from writing over each other.
var closedMu sync.Mutex

func readClosed(env string) closedNote {
	n := closedNote{Closed: map[string][]upnp.Forward{}}
	b, err := safefile.Read(filepath.Join(env, Dir, ClosedName), most)
	if err != nil {
		return n
	}
	var got closedNote
	if json.Unmarshal(b, &got) != nil {
		return n
	}
	for key, list := range got.Closed {
		if list = ofKey(key, list); len(list) > 0 {
			n.Closed[key] = list
		}
	}
	return n
}

// ofKey gives the forwards of list that key names, with every text cleaned:
// the file is in a folder others may be able to write to. A forward under
// another key than its own is left out.
func ofKey(key string, list []upnp.Forward) []upnp.Forward {
	proto, p, ok := strings.Cut(key, "/")
	port, err := strconv.Atoi(p)
	if !ok || err != nil || (proto != "tcp" && proto != "udp") || port < 1 || port > 65535 {
		return nil
	}
	var out []upnp.Forward
	for _, f := range list {
		f.RemoteHost, f.Protocol, f.InternalClient, f.Description = clean(f.RemoteHost), strings.ToUpper(clean(f.Protocol)), clean(f.InternalClient), clean(f.Description)
		if f.Protocol != strings.ToUpper(proto) || f.ExternalPort != port || len(out) >= mostClosed {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Closed gives the forwards under key (protocol/port, as "tcp/3389") that
// whitehat removed from the router and has not put back.
func Closed(env, key string) []upnp.Forward {
	closedMu.Lock()
	defer closedMu.Unlock()
	return readClosed(env).Closed[key]
}

// KeepClosed writes list as all that is still to put back under key; an empty
// list takes the key out of the note. Other keys stay as they are.
func KeepClosed(env, key string, list []upnp.Forward) error {
	closedMu.Lock()
	defer closedMu.Unlock()
	n := readClosed(env)
	if list = ofKey(key, list); len(list) > 0 {
		n.Closed[key] = list
	} else {
		delete(n.Closed, key)
	}
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, ClosedName), append(b, '\n'), 0o640)
}

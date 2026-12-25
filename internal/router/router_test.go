package router

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/upnp"
)

type fake struct {
	list []upnp.Forward
	err  error
}

func (f fake) Forwards(context.Context) ([]upnp.Forward, int, error) { return f.list, 1, f.err }
func (fake) Close(context.Context, upnp.Forward) error               { return nil }
func (fake) Reopen(context.Context, upnp.Forward) error              { return nil }
func (fake) Label() (string, string)                                 { return "Box\x1b[31m", "http://192.168.1.1/d.xml" }

func TestReadSaveLoad(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	old := Discover
	t.Cleanup(func() { Discover = old })
	env := t.TempDir()

	if due, _ := Due(env, now); !due {
		t.Error("nothing kept, and not due")
	}
	// UPnP off is the usual answer, not a problem.
	Discover = func(context.Context) (Router, error) { return nil, upnp.ErrNoRouter }
	if r := Read(context.Background(), "here", now); r.UPnP || r.Problem != "" || r.Host != "here" {
		t.Errorf("off: %+v", r)
	}
	Discover = func(context.Context) (Router, error) { return nil, errors.New("no network") }
	if r := Read(context.Background(), "here", now); r.UPnP || r.Problem == "" {
		t.Errorf("failed: %+v", r)
	}
	fw := upnp.Forward{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 3389, Enabled: true, Description: "rdp\nnext"}
	Discover = func(context.Context) (Router, error) {
		return fake{list: []upnp.Forward{fw}, err: errors.New("stopped part way")}, nil
	}
	r := Read(context.Background(), "here", now)
	if !r.UPnP || len(r.Forwards) != 1 || r.Skipped != 1 || r.Problem == "" {
		t.Fatalf("read: %+v", r)
	}
	if err := Save(env, r); err != nil {
		t.Fatal(err)
	}
	back, ok := Load(env)
	if !ok || back.File != "router/router.json" || len(back.SHA256) != 64 || back.Forwards[0].Description == "rdp\nnext" || back.Name == "Box\x1b[31m" {
		t.Errorf("load cleans and names the file: %+v", back)
	}
	if Changed(r, back) {
		t.Error("the same list read back counts as changed")
	}
	moved := back
	moved.Forwards = []upnp.Forward{fw}
	moved.Forwards[0].InternalClient = "192.168.1.21"
	if !Changed(back, moved) {
		t.Error("a forward to another computer is no change")
	}
	if due, _ := Due(env, now.Add(time.Hour)); due {
		t.Error("due an hour later")
	}
	if due, why := Due(env, now.Add(Every)); !due || why == "" {
		t.Error("not due a day later")
	}
	if len(Find(back.Forwards, "tcp", 3389)) != 1 || len(Find(back.Forwards, "udp", 3389)) != 0 {
		t.Error("find")
	}
	// A file that is not a reading is none.
	os.WriteFile(filepath.Join(env, Dir, FileName), []byte("{}"), 0o640)
	if _, ok := Load(env); ok {
		t.Error("an empty reading loads")
	}
}

func TestClosedNote(t *testing.T) {
	env := t.TempDir()
	if got := Closed(env, "tcp/3389"); len(got) != 0 {
		t.Fatalf("nothing kept: %+v", got)
	}
	a := upnp.Forward{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.0.2.20", InternalPort: 3389, Enabled: true, Description: "rdp\nnext"}
	b := upnp.Forward{RemoteHost: "198.51.100.7", ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.0.2.21", InternalPort: 3389}
	other := upnp.Forward{ExternalPort: 51413, Protocol: "UDP", InternalClient: "192.0.2.30", InternalPort: 51413}
	// A forward of another port is not kept under this key.
	if err := KeepClosed(env, "tcp/3389", []upnp.Forward{a, b, other}); err != nil {
		t.Fatal(err)
	}
	if err := KeepClosed(env, "udp/51413", []upnp.Forward{other}); err != nil {
		t.Fatal(err)
	}
	got := Closed(env, "tcp/3389")
	if len(got) != 2 || !got[0].Same(a) || !got[1].Same(b) || got[0].Description == "rdp\nnext" || !got[0].Enabled {
		t.Errorf("kept: %+v", got)
	}
	// One put back: the other stays, and so does the other key.
	if err := KeepClosed(env, "tcp/3389", []upnp.Forward{b}); err != nil {
		t.Fatal(err)
	}
	if got := Closed(env, "tcp/3389"); len(got) != 1 || !got[0].Same(b) {
		t.Errorf("one left: %+v", got)
	}
	if err := KeepClosed(env, "tcp/3389", nil); err != nil {
		t.Fatal(err)
	}
	if got := Closed(env, "tcp/3389"); len(got) != 0 {
		t.Errorf("none left: %+v", got)
	}
	if got := Closed(env, "udp/51413"); len(got) != 1 {
		t.Errorf("the other key: %+v", got)
	}
	// A note someone else wrote: a forward under a key that is not its own,
	// and a key that names no forward, are not read.
	os.WriteFile(filepath.Join(env, Dir, ClosedName), []byte(`{"closed":{"tcp/3389":[{"external_port":22,"protocol":"TCP","internal_client":"192.0.2.9","internal_port":22}],"TCP/22;x":[{"external_port":22,"protocol":"TCP"}]}}`), 0o640)
	if got := Closed(env, "tcp/3389"); len(got) != 0 {
		t.Errorf("another port under this key: %+v", got)
	}
	if got := Closed(env, "TCP/22;x"); len(got) != 0 {
		t.Errorf("a key that names no forward: %+v", got)
	}
	os.WriteFile(filepath.Join(env, Dir, ClosedName), []byte("not json"), 0o640)
	if got := Closed(env, "tcp/3389"); len(got) != 0 {
		t.Errorf("not a note: %+v", got)
	}
}

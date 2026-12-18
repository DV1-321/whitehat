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

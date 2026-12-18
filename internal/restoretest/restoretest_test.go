package restoretest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)

// fakeSys keeps what was left by its path, and reads back as each account's
// behaviour says.
type fakeSys struct {
	targets  []Target
	terr     error
	left     map[string][]byte
	plantErr map[string]error
	back     map[string]func(left []byte, since time.Time) ([][]byte, time.Time, error)
	reads    []string
}

func newFake(targets ...Target) *fakeSys {
	return &fakeSys{targets: targets, left: map[string][]byte{}, plantErr: map[string]error{},
		back: map[string]func([]byte, time.Time) ([][]byte, time.Time, error){}}
}

func (f *fakeSys) Targets(context.Context) ([]Target, error) { return f.targets, f.terr }

func (f *fakeSys) Plant(_ context.Context, t Target, content []byte) (string, error) {
	if err := f.plantErr[t.Account]; err != nil {
		return "", err
	}
	p := "/fake/" + t.Kind + "/" + t.Account + "/" + FileName
	f.left[p] = append([]byte(nil), content...)
	return p, nil
}

func (f *fakeSys) ReadBack(_ context.Context, t Target, planted string, since time.Time) ([][]byte, time.Time, error) {
	f.reads = append(f.reads, t.Account)
	if b := f.back[t.Account]; b != nil {
		return b(f.left[planted], since)
	}
	return [][]byte{f.left[planted]}, since.Add(2 * time.Hour), nil
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func fh(account string) Target {
	return Target{Kind: FileHistory, Account: account, Folder: `C:\Users\` + account + `\Contacts`, Backup: `E:\FileHistory\` + account}
}

func TestContentAndToken(t *testing.T) {
	a, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newToken()
	if !tokenRe.MatchString(a) || !tokenRe.MatchString(b) || a == b {
		t.Fatalf("tokens %q %q", a, b)
	}
	c := content(a)
	if len(c) >= 1024 || !bytes.HasPrefix(c, []byte("whitehat writes this file")) || !bytes.HasSuffix(c, []byte("token: "+a+"\n")) {
		t.Errorf("content: %d bytes: %q", len(c), c)
	}
}

func TestNotBuilt(t *testing.T) {
	dir := t.TempDir()
	if _, err := Run(context.Background(), Options{Dir: dir}); !errors.Is(err, ErrNotBuilt) {
		t.Fatal(err)
	}
	if _, ok := Last(dir); ok {
		t.Error("a record was kept")
	}
}

func TestFirstWeek(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	sam := fh("sam")
	sam.Skip = "File History copies to a network folder, which whitehat's task cannot open"
	sys := newFake(fh("alex"), sam, Target{Kind: TimeMachine, Folder: "/Users/Shared"}, fh("Alex"), Target{Kind: "other", Account: "x"}, fh("kim"))
	sys.plantErr["kim"] = errors.New("the disk is full")
	var log strings.Builder
	rec, err := Run(context.Background(), Options{Dir: dir, Sys: sys, Now: c.Now, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Last) != 0 || len(sys.reads) != 0 {
		t.Errorf("checked in the first week: %+v %v", rec.Last, sys.reads)
	}
	// alex, sam, Time Machine, kim; the second alex and the unknown kind are passed over.
	if len(rec.Places) != 4 || len(sys.left) != 2 {
		t.Fatalf("places: %+v", rec.Places)
	}
	alex, smb, tm, kim := rec.Places[0], rec.Places[1], rec.Places[2], rec.Places[3]
	if alex.Result != "" || !tokenRe.MatchString(alex.Token) || alex.Sum != sum(sys.left[alex.Path]) || !alex.Planted.Equal(t0) ||
		!bytes.Contains(sys.left[alex.Path], []byte(alex.Token)) {
		t.Errorf("alex: %+v", alex)
	}
	if tm.Token == alex.Token || tm.Account != "" || tm.Kind != TimeMachine {
		t.Errorf("time machine: %+v", tm)
	}
	if smb.Result != Skip || smb.Token != "" || smb.Detail != sam.Skip {
		t.Errorf("network: %+v", smb)
	}
	if kim.Result != Skip || !strings.Contains(kim.Detail, "the disk is full") || kim.Path != "" {
		t.Errorf("kim: %+v", kim)
	}
	if !strings.Contains(log.String(), "left /fake/") {
		t.Errorf("log: %s", log.String())
	}
	if last, ok := Last(dir); !ok || len(last.Places) != 4 {
		t.Errorf("record: %+v", last)
	}
	if Due(dir, t0.Add(6*24*time.Hour)) || !Due(dir, t0.Add(Every-time.Hour)) || !Due(dir, t0.Add(-48*time.Hour)) {
		t.Error("due")
	}
}

func TestSecondWeek(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	names := []string{"found", "missing", "waiting", "nodisk", "notyet", "soon", "nodate", "gone", "skipnow"}
	var targets []Target
	for _, n := range names {
		targets = append(targets, fh(n))
	}
	sys := newFake(targets...)
	if _, err := Run(context.Background(), Options{Dir: dir, Sys: sys, Now: c.Now}); err != nil {
		t.Fatal(err)
	}
	week1, _ := Last(dir)

	sys.back["found"] = func(left []byte, since time.Time) ([][]byte, time.Time, error) {
		return [][]byte{[]byte("an older week's copy"), left}, since.Add(2 * time.Hour), nil
	}
	sys.back["missing"] = func(_ []byte, since time.Time) ([][]byte, time.Time, error) {
		return [][]byte{[]byte("an older week's copy")}, since.Add(72 * time.Hour), nil
	}
	sys.back["waiting"] = func(_ []byte, since time.Time) ([][]byte, time.Time, error) {
		return nil, since.Add(-time.Hour), nil
	}
	sys.back["nodisk"] = func([]byte, time.Time) ([][]byte, time.Time, error) {
		return nil, time.Time{}, errors.New("the backup disk E: is not plugged in now")
	}
	sys.back["notyet"] = func([]byte, time.Time) ([][]byte, time.Time, error) {
		return nil, time.Time{}, NotYet("the backup disk E: holds no File History copies for this account yet")
	}
	sys.back["soon"] = func(_ []byte, since time.Time) ([][]byte, time.Time, error) {
		return nil, since.Add(30 * time.Minute), nil
	}
	sys.back["nodate"] = func([]byte, time.Time) ([][]byte, time.Time, error) { return nil, time.Time{}, nil }
	sys.targets = sys.targets[:len(sys.targets)-2] // gone is gone, skipnow comes back with a reason
	skip := fh("skipnow")
	skip.Skip = "File History copies to a network folder, which whitehat's task cannot open"
	sys.targets = append(sys.targets, skip)

	c.now = t0.Add(Every)
	rec, err := Run(context.Background(), Options{Dir: dir, Sys: sys, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Place{}
	for _, p := range rec.Last {
		got[p.Account] = p
	}
	want := map[string]struct{ result, words string }{
		"found":   {Found, "File History gave back the test file left on 2026-12-11 09:00 UTC, from its backup of 2026-12-11 11:00 UTC"},
		"missing": {Missing, "after the test file was left"},
		"waiting": {Waiting, "has not run since the test file was left on 2026-12-11 09:00 UTC; it last ran on 2026-12-11 08:00 UTC"},
		"nodisk":  {Skip, "the backup disk E: is not plugged in now"},
		"notyet":  {Waiting, "holds no File History copies for this account yet"},
		"soon":    {Waiting, "within an hour"},
		"nodate":  {Waiting, "could not tell when File History last ran"},
		"gone":    {Skip, "File History is no longer set up for gone"},
		"skipnow": {Skip, "network folder"},
	}
	if len(got) != len(want) {
		t.Fatalf("checked: %+v", rec.Last)
	}
	for n, w := range want {
		p := got[n]
		if p.Result != w.result || !strings.Contains(p.Detail, w.words) || !p.Checked.Equal(c.now) {
			t.Errorf("%s: %+v", n, p)
		}
	}
	if !got["found"].BackupAt.Equal(t0.Add(2*time.Hour)) || !got["nodisk"].BackupAt.IsZero() {
		t.Errorf("backup times: %v %v", got["found"].BackupAt, got["nodisk"].BackupAt)
	}
	// ReadBack is not asked about a backup that is gone or that says why not.
	for _, r := range sys.reads {
		if r == "gone" || r == "skipnow" {
			t.Errorf("read %s", r)
		}
	}
	// New files with new tokens, for the backups there are now.
	if len(rec.Places) != len(names)-1 {
		t.Fatalf("places: %+v", rec.Places)
	}
	for i, p := range rec.Places[:len(rec.Places)-1] {
		if p.Token == "" || p.Token == week1.Places[i].Token || !p.Planted.Equal(c.now) {
			t.Errorf("not left anew: %+v", p)
		}
	}
	if p := rec.Places[len(rec.Places)-1]; p.Result != Skip || p.Token != "" {
		t.Errorf("skipnow: %+v", p)
	}
}

func TestTargetsFail(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	sys := newFake(fh("alex"))
	Run(context.Background(), Options{Dir: dir, Sys: sys, Now: c.Now})
	sys.terr = errors.New("the list of accounts could not be read")
	c.now = t0.Add(Every)
	rec, err := Run(context.Background(), Options{Dir: dir, Sys: sys, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Problems) != 1 || len(rec.Places) != 0 || len(rec.Last) != 1 || rec.Last[0].Result != Skip ||
		!strings.Contains(rec.Last[0].Detail, "could not be listed") || len(sys.reads) != 0 {
		t.Errorf("%+v", rec)
	}
	// The next try is a week later, not every hour.
	if Due(dir, c.now.Add(24*time.Hour)) {
		t.Error("due the next day")
	}
}

// A record of an older version, without Sum, compares with the file this
// version writes; a place that is not a file left is never read.
func TestOldAndOddRecords(t *testing.T) {
	dir := t.TempDir()
	tok := strings.Repeat("ab", 16)
	path := "/fake/" + FileHistory + "/alex/" + FileName
	rec := Record{At: t0, Places: []Place{
		{Kind: FileHistory, Account: "alex", Path: path, Token: tok, Planted: t0},
		{Kind: FileHistory, Account: "bad", Path: "/x", Token: "../../etc", Planted: t0},
		{Kind: FileHistory, Account: "skipped", Path: "/y", Token: tok, Planted: t0, Result: Skip},
		{Kind: "other", Account: "odd", Path: "/z", Token: tok, Planted: t0},
	}}
	if err := writeJSON(filepath.Join(dir, Name), rec); err != nil {
		t.Fatal(err)
	}
	sys := newFake(fh("alex"), fh("bad"), fh("skipped"))
	sys.left[path] = content(tok)
	got, err := Run(context.Background(), Options{Dir: dir, Sys: sys, Now: func() time.Time { return t0.Add(Every) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Last) != 1 || got.Last[0].Result != Found || len(sys.reads) != 1 {
		t.Errorf("%+v %v", got.Last, sys.reads)
	}
}

func TestDue(t *testing.T) {
	dir := t.TempDir()
	if !Due(dir, t0) {
		t.Error("nothing yet")
	}
	if err := writeJSON(filepath.Join(dir, Name), Record{At: t0}); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[time.Duration]bool{0: false, 24 * time.Hour: false, Every - 2*time.Hour: false, Every - time.Hour: true, -12 * time.Hour: false, -48 * time.Hour: true} {
		if Due(dir, t0.Add(d)) != want {
			t.Errorf("%v: %v", d, !want)
		}
	}
	os.WriteFile(filepath.Join(dir, Name), []byte("{not json"), 0o644)
	if !Due(dir, t0) {
		t.Error("a record that cannot be read")
	}
}

func TestRows(t *testing.T) {
	dir := t.TempDir()
	if Rows(dir) != nil {
		t.Error("rows without a record")
	}
	long := strings.Repeat("é", 200) // 400 bytes
	rec := Record{At: t0,
		Last: []Place{{Kind: FileHistory, Account: "alex", Path: `C:\Users\alex\Contacts\` + FileName, Token: strings.Repeat("a", 32),
			Planted: t0.Add(-Every), Result: Missing, Detail: "ran\x1b[2J and \u202egone", Checked: t0, BackupAt: t0.Add(-time.Hour)}},
		Places: []Place{
			{Kind: FileHistory, Account: "alex", Path: `C:\Users\alex\Contacts\` + FileName, Token: strings.Repeat("b", 32), Planted: t0},
			{Kind: TimeMachine, Result: Skip, Detail: long, Checked: t0},
		},
		Problems: []string{"something"},
	}
	if err := writeJSON(filepath.Join(dir, Name), rec); err != nil {
		t.Fatal(err)
	}
	rows := Rows(dir)
	for _, r := range rows {
		for k, v := range r {
			if strings.Contains(v, strings.Repeat("a", 32)) || strings.Contains(v, strings.Repeat("b", 32)) {
				t.Errorf("a token in the table: %s", k)
			}
		}
	}
	rows = append(rows,
		map[string]string{"kind": "checked", "at": t0.Format(time.RFC3339), "backup": "other", "result": Found},
		map[string]string{"kind": "checked", "at": t0.Format(time.RFC3339), "backup": FileHistory, "result": "great"},
		map[string]string{"kind": "left", "at": t0.Format(time.RFC3339), "backup": FileHistory, "result": Found},
		map[string]string{"kind": "else", "at": t0.Format(time.RFC3339)},
		map[string]string{"kind": "checked", "at": "yesterday", "backup": FileHistory, "result": Found})
	back, ok := FromRows(rows)
	if !ok || !back.At.Equal(t0) || len(back.Last) != 1 || len(back.Places) != 2 || len(back.Problems) != 1 {
		t.Fatalf("back: %+v", back)
	}
	l := back.Last[0]
	if l.Result != Missing || l.Account != "alex" || !l.Planted.Equal(t0.Add(-Every)) || !l.BackupAt.Equal(t0.Add(-time.Hour)) || l.Token != "" {
		t.Errorf("checked: %+v", l)
	}
	if strings.ContainsAny(l.Detail, "\x1b\u202e") {
		t.Errorf("characters not shown: %q", l.Detail)
	}
	if d := back.Places[1].Detail; len(d) > 300 || !utf8.ValidString(d) {
		t.Errorf("long words: %d bytes", len(d))
	}
	if _, ok := FromRows(nil); ok {
		t.Error("nothing read as a record")
	}
	// A computer with no backup to test says so.
	if err := writeJSON(filepath.Join(dir, Name), Record{At: t0}); err != nil {
		t.Fatal(err)
	}
	rows = Rows(dir)
	if len(rows) != 1 || rows[0]["kind"] != "none" {
		t.Fatalf("none: %v", rows)
	}
	if r, ok := FromRows(rows); !ok || len(r.Places)+len(r.Last) != 0 {
		t.Errorf("none back: %+v", r)
	}
}

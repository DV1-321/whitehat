package locker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func chainPath(env string) string { return filepath.Join(env, Dir, ChainName) }
func headPath(env string) string  { return filepath.Join(env, Dir, HeadName) }

// fill appends n entries and returns the last head.
func fill(t *testing.T, env string, n int) Head {
	t.Helper()
	var h Head
	for i := 0; i < n; i++ {
		var err error
		h, err = Append(env, "decoy-read", map[string]string{"n": strconv.Itoa(i)}, nil, t0.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func lines(t *testing.T, env string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(chainPath(env))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
}

func entries(t *testing.T, env string) []Entry {
	t.Helper()
	var out []Entry
	for _, l := range lines(t, env) {
		var e Entry
		if err := json.Unmarshal(l, &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func writeLines(t *testing.T, env string, ls [][]byte) {
	t.Helper()
	if err := os.WriteFile(chainPath(env), append(bytes.Join(ls, []byte("\n")), '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestAppendVerifyRoundTrip(t *testing.T) {
	env := t.TempDir()
	if h, p := Verify(env); !h.Empty() || p != "" {
		t.Fatalf("no record yet: got %+v %q", h, p)
	}
	if Rows(env) != nil {
		t.Fatal("no record: no rows")
	}
	last := fill(t, env, 3)
	h, p := Verify(env)
	if p != "" || h != last || h.Seq != 2 {
		t.Fatalf("got %+v %q, want %+v", h, p, last)
	}
	es := entries(t, env)
	if len(es) != 3 {
		t.Fatalf("%d lines", len(es))
	}
	ls := lines(t, env)
	for i, e := range es {
		if e.Seq != i || e.Kind != "decoy-read" || !e.At.Equal(t0.Add(time.Duration(i)*time.Minute)) || e.Found != "" {
			t.Errorf("entry %d: %+v", i, e)
		}
		if (i == 0) != (e.Genesis != "") {
			t.Errorf("entry %d: the random value belongs in entry 0 only", i)
		}
		if i > 0 && e.Prev != sha(ls[i-1]) {
			t.Errorf("entry %d does not name the line before", i)
		}
	}
	if es[0].Prev != "" || len(es[0].Genesis) != 32 {
		t.Errorf("entry 0: %+v", es[0])
	}
	if h.SHA256 != sha(ls[2]) {
		t.Error("the head is not the hash of the last line")
	}
	hb, err := os.ReadFile(headPath(env))
	if err != nil {
		t.Fatal(err)
	}
	if h.Genesis == es[0].Genesis || bytes.Contains(hb, []byte(es[0].Genesis)) {
		t.Error("the head must name the record without holding the random value")
	}
	if !bytes.Contains(hb, []byte(h.SHA256)) {
		t.Error("head.json does not hold the head")
	}
}

func TestVerifyFindsDamage(t *testing.T) {
	cases := []struct {
		name string
		do   func(t *testing.T, env string)
		want string
	}{
		{"a line in the middle edited", func(t *testing.T, env string) {
			ls := lines(t, env)
			ls[1] = bytes.Replace(ls[1], []byte(`"n":"1"`), []byte(`"n":"9"`), 1)
			writeLines(t, env, ls)
		}, "line 3 of the record does not follow"},
		{"the last line edited", func(t *testing.T, env string) {
			ls := lines(t, env)
			ls[3] = bytes.Replace(ls[3], []byte(`"n":"3"`), []byte(`"n":"9"`), 1)
			writeLines(t, env, ls)
		}, "not the one its head file names"},
		{"the first line removed", func(t *testing.T, env string) {
			writeLines(t, env, lines(t, env)[1:])
		}, "line 1 of the record is not readable"},
		{"a middle line removed", func(t *testing.T, env string) {
			ls := lines(t, env)
			writeLines(t, env, append(ls[:1:1], ls[2:]...))
		}, "line 2 of the record is out of order"},
		// Nothing in the lines that are left shows this: only head.json does.
		{"the last line removed", func(t *testing.T, env string) {
			writeLines(t, env, lines(t, env)[:3])
		}, "fewer entries than its head file says"},
		{"the last two lines removed", func(t *testing.T, env string) {
			writeLines(t, env, lines(t, env)[:2])
		}, "fewer entries than its head file says"},
		{"the record deleted, head.json left", func(t *testing.T, env string) {
			os.Remove(chainPath(env))
		}, "the record is gone and its head file is still there"},
		{"head.json deleted", func(t *testing.T, env string) {
			os.Remove(headPath(env))
		}, "the head file of the record is gone"},
		{"head.json is not a head", func(t *testing.T, env string) {
			os.WriteFile(headPath(env), []byte("{\"seq\":3}\n"), 0o640)
		}, "the head file of the record is not readable"},
		{"head.json has a field too many", func(t *testing.T, env string) {
			b, _ := os.ReadFile(headPath(env))
			os.WriteFile(headPath(env), bytes.Replace(b, []byte("{"), []byte(`{"extra":1,`), 1), 0o640)
		}, "the head file of the record is not readable"},
		{"an old head.json put back", func(t *testing.T, env string) {
			old, _ := os.ReadFile(headPath(env))
			fill(t, env, 1)
			os.WriteFile(headPath(env), old, 0o640)
		}, "more entries than its head file says"},
		{"head.json of another record", func(t *testing.T, env string) {
			other := t.TempDir()
			fill(t, other, 4)
			b, _ := os.ReadFile(headPath(other))
			os.WriteFile(headPath(env), b, 0o640)
		}, "names another record"},
		{"a line that is not an entry added", func(t *testing.T, env string) {
			writeLines(t, env, append(lines(t, env), []byte("not json")))
		}, "line 5 of the record is not readable"},
		{"a line with a field too many", func(t *testing.T, env string) {
			ls := lines(t, env)
			ls[2] = bytes.Replace(ls[2], []byte("{"), []byte(`{"extra":1,`), 1)
			writeLines(t, env, ls)
		}, "line 3 of the record is not readable"},
		{"a line of an unknown kind", func(t *testing.T, env string) {
			ls := lines(t, env)
			ls[2] = bytes.Replace(ls[2], []byte("decoy-read"), []byte("decoy-other"), 1)
			writeLines(t, env, ls)
		}, "line 3 of the record is not readable"},
		{"the last line repeated", func(t *testing.T, env string) {
			ls := lines(t, env)
			writeLines(t, env, append(ls, ls[3]))
		}, "line 5 of the record is out of order"},
		{"a second first line", func(t *testing.T, env string) {
			ls := lines(t, env)
			writeLines(t, env, append(ls, ls[0]))
		}, "line 5 of the record is not readable"},
		{"an empty line inside", func(t *testing.T, env string) {
			ls := lines(t, env)
			writeLines(t, env, [][]byte{ls[0], {}, ls[1], ls[2], ls[3]})
		}, "line 2 of the record is not readable"},
		{"the last line cut short", func(t *testing.T, env string) {
			raw, _ := os.ReadFile(chainPath(env))
			os.WriteFile(chainPath(env), raw[:len(raw)-10], 0o640)
		}, "the last line of the record is not complete"},
		{"emptied", func(t *testing.T, env string) {
			os.WriteFile(chainPath(env), nil, 0o640)
		}, "the record is empty"},
		{"garbage", func(t *testing.T, env string) {
			os.WriteFile(chainPath(env), []byte{0, 1, 2, 0xff, '\n'}, 0o640)
		}, "line 1 of the record is not readable"},
		{"too large", func(t *testing.T, env string) {
			os.WriteFile(chainPath(env), bytes.Repeat([]byte("x"), MaxChain+1), 0o640)
		}, "too large"},
		{"a folder where the record was", func(t *testing.T, env string) {
			os.Remove(chainPath(env))
			os.Mkdir(chainPath(env), 0o750)
		}, "not a plain file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := t.TempDir()
			fill(t, env, 4)
			if _, p := Verify(env); p != "" {
				t.Fatalf("before: %q", p)
			}
			c.do(t, env)
			_, p := Verify(env)
			if !strings.Contains(p, c.want) {
				t.Fatalf("got %q, want it to hold %q", p, c.want)
			}
			if rows := Rows(env); len(rows) != 1 || rows[0]["state"] != "broken" || len(rows[0]) != 2 {
				t.Errorf("a record with a problem travels as one row that says so: %v", rows)
			}
		})
	}
}

// Whoever controls the computer can delete the record and write a new one
// with a head file to match. Verify cannot tell: only the other host's
// witness copy (or an anchor already on the phone) does.
func TestRewrittenFromScratchIsCaughtByWitnessOnly(t *testing.T) {
	env, other := t.TempDir(), t.TempDir()
	before := fill(t, env, 3)
	if p, err := Witness(other, "alpha", Rows(env), t0); err != nil || len(p) != 0 {
		t.Fatal(p, err)
	}
	if err := os.RemoveAll(filepath.Join(env, Dir)); err != nil {
		t.Fatal(err)
	}
	after := fill(t, env, 3)
	if _, p := Verify(env); p != "" {
		t.Fatalf("Verify is not expected to see this, and said %q", p)
	}
	if Anchor(before) == Anchor(after) {
		t.Error("the anchor on the phone must not fit the new record")
	}
	p, err := Witness(other, "alpha", Rows(env), t0.Add(time.Hour))
	if err != nil || len(p) != 1 || p[0] != ProblemGenesis {
		t.Fatalf("got %q %v, want %q", p, err, ProblemGenesis)
	}
}

// The same, keeping entry 0 so that the record keeps its name.
func TestRewrittenAfterEntry0IsCaughtByWitnessOnly(t *testing.T) {
	env, other := t.TempDir(), t.TempDir()
	fill(t, env, 3)
	if p, err := Witness(other, "alpha", Rows(env), t0); err != nil || len(p) != 0 {
		t.Fatal(p, err)
	}
	first := lines(t, env)[0]
	writeLines(t, env, [][]byte{first})
	// The attacker writes a head file to match, as Append would have.
	var e Entry
	json.Unmarshal(first, &e)
	b, _ := json.Marshal(headFile{Head: Head{Seq: 0, SHA256: sha(first), Genesis: genesisID(e.Genesis)}, At: e.At})
	os.WriteFile(headPath(env), b, 0o640)
	for i := 0; i < 2; i++ {
		if _, err := Append(env, "watch", map[string]string{"n": "other"}, nil, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, p := Verify(env); p != "" {
		t.Fatalf("Verify is not expected to see this, and said %q", p)
	}
	p, err := Witness(other, "alpha", Rows(env), t0.Add(time.Hour))
	if err != nil || !has(p, ProblemHead) || !has(p, ProblemEntry) {
		t.Fatalf("got %q %v", p, err)
	}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestAppendOnADamagedRecord(t *testing.T) {
	t.Run("a cut tail is written over and the entry says so", func(t *testing.T) {
		env := t.TempDir()
		fill(t, env, 4)
		writeLines(t, env, lines(t, env)[:3])
		_, before := Verify(env)
		h, err := Append(env, "watch", nil, nil, t0)
		if err != nil || h.Seq != 3 {
			t.Fatal(h, err)
		}
		es := entries(t, env)
		if es[3].Found != before || before == "" {
			t.Fatalf("found %q, want %q", es[3].Found, before)
		}
		if _, p := Verify(env); p != "" {
			t.Fatal(p)
		}
	})
	for name, damage := range map[string]func(env string){
		"a broken line":       func(env string) { os.WriteFile(chainPath(env), []byte("not json\n"), 0o640) },
		"a folder":            func(env string) { os.Remove(chainPath(env)); os.Mkdir(chainPath(env), 0o750) },
		"too large":           func(env string) { os.WriteFile(chainPath(env), bytes.Repeat([]byte("x"), MaxChain+1), 0o640) },
		"deleted, head there": func(env string) { os.Remove(chainPath(env)) },
	} {
		t.Run(name+": a new record is started and says why", func(t *testing.T) {
			env := t.TempDir()
			old := fill(t, env, 4)
			damage(env)
			_, before := Verify(env)
			h, err := Append(env, "watch", nil, nil, t0)
			if err != nil || h.Seq != 0 || h.Genesis == old.Genesis {
				t.Fatal(h, err)
			}
			if es := entries(t, env); len(es) != 1 || es[0].Found != before || before == "" {
				t.Fatalf("%+v, want found %q", es, before)
			}
			if _, p := Verify(env); p != "" {
				t.Fatal(p)
			}
			aside, _ := filepath.Glob(filepath.Join(env, Dir, setAsideName+"*"))
			if want := 1; name == "deleted, head there" {
				want = 0
				if len(aside) != want {
					t.Fatalf("set aside: %v", aside)
				}
			} else if len(aside) != want {
				t.Fatalf("the damaged record must be kept: %v", aside)
			}
		})
	}
}

func TestFacts(t *testing.T) {
	long := strings.Repeat("\u00E9", 400) // 800 bytes
	cases := []struct{ name, in, want string }{
		{"plain", "reader.example", "reader.example"},
		{"right-to-left override", "invoice\u202Egpj.exe", "invoicegpj.exe"},
		{"other direction marks", "a\u200Eb\u200Fc\u2066d\u2069e\u061Cf", "abcdef"},
		{"zero width", "ad\u200Bmin\uFEFF", "admin"},
		{"line breaks and tabs", "one\r\ntwo\tthree\x00four", "one two three four"},
		{"line separators", "one\u2028two\u2029three", "one two three"},
		{"escape", "\x1b[31mred\x1b[0m", "[31mred [0m"},
		{"spaces", "  a   b  ", "a b"},
		{"not UTF-8", "a\xffb", "a\uFFFDb"},
		{"long", long, strings.Repeat("\u00E9", 150)},
		{"long, cut inside a character", "x" + long, "x" + strings.Repeat("\u00E9", 149)},
	}
	facts := map[string]string{}
	for i, c := range cases {
		facts[fmt.Sprintf("k%d", i)] = c.in
	}
	env := t.TempDir()
	if _, err := Append(env, "decoy-signin", facts, nil, t0); err != nil {
		t.Fatal(err)
	}
	got := entries(t, env)[0].Facts
	for i, c := range cases {
		v := got[fmt.Sprintf("k%d", i)]
		if v != c.want {
			t.Errorf("%s: got %q, want %q", c.name, v, c.want)
		}
		if len(v) > MaxValue || !utf8.ValidString(v) {
			t.Errorf("%s: %d bytes, valid %v", c.name, len(v), utf8.ValidString(v))
		}
	}
	if raw, _ := os.ReadFile(chainPath(env)); bytes.ContainsRune(raw, 0x202E) || bytes.Count(raw, []byte("\n")) != 1 {
		t.Error("the record holds a direction character or a line break from a fact")
	}
	if _, p := Verify(env); p != "" {
		t.Fatal(p)
	}
}

func TestAppendRefuses(t *testing.T) {
	many := map[string]string{}
	for i := 0; i <= MaxFacts; i++ {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	cases := []struct {
		name  string
		kind  string
		facts map[string]string
	}{
		{"unknown kind", "decoy-other", nil},
		{"empty kind", "", nil},
		{"kind in capitals", "Seal", nil},
		{"too many facts", "seal", many},
		{"empty fact name", "seal", map[string]string{"": "v"}},
		{"fact name in capitals", "seal", map[string]string{"User": "v"}},
		{"fact name with a space", "seal", map[string]string{"a b": "v"}},
		{"fact name with a line break", "seal", map[string]string{"a\nb": "v"}},
		{"fact name too long", "seal", map[string]string{strings.Repeat("a", 33): "v"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := t.TempDir()
			if h, err := Append(env, c.kind, c.facts, nil, t0); err == nil || !h.Empty() {
				t.Fatalf("got %+v %v", h, err)
			}
			if _, err := os.Stat(filepath.Join(env, Dir)); err == nil {
				t.Error("a refused entry must write nothing")
			}
		})
	}
	// The limits themselves are allowed.
	delete(many, "k0")
	many[strings.Repeat("a", 32)] = "v"
	delete(many, "k1")
	for _, k := range Kinds {
		if _, err := Append(t.TempDir(), k, many, nil, t0); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}

func TestFiles(t *testing.T) {
	dir, env := t.TempDir(), t.TempDir()
	note := filepath.Join(dir, "note.txt")
	os.WriteFile(note, []byte("hello"), 0o640)
	big := filepath.Join(dir, "big.bin")
	os.WriteFile(big, []byte("more than ten bytes"), 0o640)
	defer func(n int64) { maxFileSize = n }(maxFileSize)
	maxFileSize = 10

	sum := sha256.Sum256([]byte("hello"))
	if _, err := Append(env, "contain", nil, []string{note, filepath.Join(dir, "missing.txt"), dir, big}, t0); err != nil {
		t.Fatal(err)
	}
	fs := entries(t, env)[0].Files
	want := []File{
		{Name: filepath.ToSlash(note), SHA256: hex.EncodeToString(sum[:]), Size: 5},
		{Name: filepath.ToSlash(filepath.Join(dir, "missing.txt")), Problem: FileUnreadable},
		{Name: filepath.ToSlash(dir), Problem: FileNotPlain},
		{Name: filepath.ToSlash(big), Size: 19, Problem: FileTooLarge},
	}
	if len(fs) != len(want) {
		t.Fatalf("%+v", fs)
	}
	for i := range want {
		if fs[i] != want[i] {
			t.Errorf("file %d: got %+v, want %+v", i, fs[i], want[i])
		}
	}

	// More files than an entry holds: the rest are counted, not dropped unsaid.
	var many []string
	for i := 0; i < MaxFiles+3; i++ {
		many = append(many, note)
	}
	if _, err := Append(env, "contain", nil, many, t0); err != nil {
		t.Fatal(err)
	}
	if e := entries(t, env)[1]; len(e.Files) != MaxFiles || e.Left != 3 {
		t.Errorf("%d files, %d left out", len(e.Files), e.Left)
	}
	// A file name is a host's text too.
	odd := filepath.Join(dir, "a\u202Eb.txt")
	if err := os.WriteFile(odd, []byte("x"), 0o640); err == nil {
		Append(env, "contain", nil, []string{odd}, t0)
		if e := entries(t, env)[2]; strings.ContainsRune(e.Files[0].Name, 0x202E) || e.Files[0].SHA256 == "" {
			t.Errorf("%+v", e.Files[0])
		}
	}
	if _, p := Verify(env); p != "" {
		t.Fatal(p)
	}
}

func TestAnchor(t *testing.T) {
	env := t.TempDir()
	h1 := fill(t, env, 1)
	h2 := fill(t, env, 1)
	a1, a2 := Anchor(h1), Anchor(h2)
	if !ValidAnchor(a1) || !ValidAnchor(a2) || a1 == a2 || a1 != Anchor(h1) {
		t.Fatalf("%q %q", a1, a2)
	}
	if strings.Contains(h1.SHA256, a1) || strings.Contains(h1.Genesis, a1) {
		t.Error("the anchor must not be a piece of the head")
	}
	// The same entry in another record gives another anchor: the random value
	// of entry 0 is under it.
	other := Head{Seq: h1.Seq, SHA256: h1.SHA256, Genesis: strings.Repeat("0", 32)}
	if Anchor(other) == a1 {
		t.Error("the anchor does not rest on the record's name")
	}
	if seq := (Head{Seq: 5, SHA256: h1.SHA256, Genesis: h1.Genesis}); Anchor(seq) == a1 {
		t.Error("the anchor does not rest on the entry's number")
	}
	// The witness copy on the other host gives the same anchor.
	dir := t.TempDir()
	Witness(dir, "alpha", Rows(env), t0)
	if seen, ok := Witnessed(dir, "alpha"); !ok || Anchor(seen.Head()) != a2 {
		t.Error("the witness copy does not give the anchor")
	}
	for _, h := range []Head{{}, {Seq: -1, SHA256: h1.SHA256, Genesis: h1.Genesis}, {SHA256: "abc", Genesis: h1.Genesis}, {SHA256: h1.SHA256, Genesis: "x"}} {
		if a := Anchor(h); a != "" {
			t.Errorf("a head that names no record has no anchor, got %q", a)
		}
	}
	valid := []struct {
		s    string
		want bool
	}{
		{a1, true}, {"0123456789abcdef", true},
		{"", false}, {"0123456789abcde", false}, {"0123456789abcdef0", false}, {"0123456789ABCDEF", false},
		{"0123456789abcdeg", false}, {"0123456789abcde\n", false}, {"0123456789abcdef\n", false}, {" 123456789abcdef", false},
		{"\uFF10123456789abcde", false}, {strings.Repeat("a", 64), false},
	}
	for _, v := range valid {
		if ValidAnchor(v.s) != v.want {
			t.Errorf("ValidAnchor(%q) = %v", v.s, !v.want)
		}
	}
}

func TestRows(t *testing.T) {
	env, dir := t.TempDir(), t.TempDir()
	note := filepath.Join(dir, "name-marker.txt")
	os.WriteFile(note, []byte("x"), 0o640)
	for _, n := range []int{1, 5, RowEntries, RowEntries + 5} {
		var h Head
		for len(Rows(env))-1 < n && (h.Empty() || h.Seq+1 < n) {
			var err error
			if h, err = Append(env, "decoy-touched", map[string]string{"who": "fact-marker"}, []string{note}, t0.Add(time.Duration(h.Seq)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		rows := Rows(env)
		want := n
		if want > RowEntries {
			want = RowEntries
		}
		if len(rows) != want+1 {
			t.Fatalf("%d entries: %d rows", n, len(rows))
		}
		es := entries(t, env)
		head := rows[0]
		if head["kind"] != "head" || head["state"] != "ok" || head["genesis"] != h.Genesis || head["seq"] != strconv.Itoa(n-1) ||
			head["sha256"] != h.SHA256 || head["at"] != es[n-1].At.Format(time.RFC3339) || len(head) != 6 {
			t.Fatalf("%d entries: head row %v", n, head)
		}
		ls := lines(t, env)
		for i, r := range rows[1:] {
			seq := n - want + i
			if r["kind"] != "entry" || r["seq"] != strconv.Itoa(seq) || r["sha256"] != sha(ls[seq]) || len(r) != 3 {
				t.Fatalf("%d entries: row %d is %v", n, i, r)
			}
		}
		all := fmt.Sprint(rows)
		if strings.Contains(all, "marker") || strings.Contains(all, es[0].Genesis) {
			t.Fatal("rows hold a fact, a file name or the random value")
		}
		if p, err := Witness(dir, "alpha", rows, t0); err != nil || len(p) != 0 {
			t.Fatalf("%d entries: what Rows writes, Witness must read: %q %v", n, p, err)
		}
	}
}

// Rows as another host would send them, without a record behind them.
func mkRows(genesis byte, seq int, variant func(i int) string) []map[string]string {
	sum := func(i int) string { return sha([]byte(fmt.Sprintf("%c %d %s", genesis, i, variant(i)))) }
	rows := []map[string]string{{"kind": "head", "state": "ok", "genesis": strings.Repeat(string(genesis), 32), "seq": strconv.Itoa(seq),
		"sha256": sum(seq), "at": "2026-01-02T03:04:05Z"}}
	for i := seq - RowEntries + 1; i <= seq; i++ {
		if i >= 0 {
			rows = append(rows, map[string]string{"kind": "entry", "seq": strconv.Itoa(i), "sha256": sum(i)})
		}
	}
	return rows
}

func TestWitness(t *testing.T) {
	same := func(int) string { return "" }
	otherLast := func(n int) func(int) string {
		return func(i int) string {
			if i == n {
				return "changed"
			}
			return ""
		}
	}
	dir := t.TempDir()
	// The steps follow each other on one witness copy.
	steps := []struct {
		name string
		rows []map[string]string
		want []string
	}{
		{"nothing sent, nothing known", nil, nil},
		{"first time", mkRows('a', 2, same), nil},
		{"the same again", mkRows('a', 2, same), nil},
		{"it grew", mkRows('a', 4, same), nil},
		{"it grew past what one statement holds", mkRows('a', 60, same), nil},
		{"its end was cut off", mkRows('a', 58, same), []string{ProblemBack}},
		{"reported once", mkRows('a', 58, same), nil},
		{"as many entries, another last one", mkRows('a', 58, otherLast(58)), []string{ProblemHead}},
		{"it grew, with an earlier entry changed", mkRows('a', 61, otherLast(50)), []string{ProblemEntry}},
		{"cut off and rewritten", mkRows('a', 55, otherLast(54)), []string{ProblemBack, ProblemEntry}},
		{"another record", mkRows('b', 55, otherLast(54)), []string{ProblemGenesis}},
		{"another record with fewer entries is one problem", mkRows('c', 1, same), []string{ProblemGenesis}},
		{"nothing sent", nil, []string{ProblemGone}},
		{"nothing sent again is said again", []map[string]string{}, []string{ProblemGone}},
		{"its own record does not verify", []map[string]string{{"kind": "head", "state": "broken"}}, []string{ProblemBroken}},
		{"the copy was kept through that", mkRows('c', 1, same), nil},
		{"and it goes on", mkRows('c', 2, same), nil},
	}
	for i, s := range steps {
		got, err := Witness(dir, "alpha", s.rows, t0.Add(time.Duration(i)*time.Hour))
		if err != nil || strings.Join(got, "|") != strings.Join(s.want, "|") {
			t.Fatalf("%s: got %q %v, want %q", s.name, got, err, s.want)
		}
	}
	seen, ok := Witnessed(dir, "alpha")
	if !ok || seen.Seq != 2 || seen.Genesis != strings.Repeat("c", 32) || !seen.First.Equal(t0.Add(time.Hour)) || !seen.Seen.Equal(t0.Add(16*time.Hour)) {
		t.Fatalf("%+v %v", seen, ok)
	}
	var whats []string
	for _, b := range seen.Breaks {
		whats = append(whats, b.What)
	}
	if want := []string{ProblemBack, ProblemHead, ProblemEntry, ProblemBack, ProblemEntry, ProblemGenesis, ProblemGenesis}; strings.Join(whats, "|") != strings.Join(want, "|") {
		t.Errorf("the breaks kept: %q", whats)
	}
	if _, err := os.Stat(filepath.Join(dir, WitnessDir, "alpha.json")); err != nil {
		t.Error(err)
	}
	// Another host has its own copy.
	if p, err := Witness(dir, "bravo", mkRows('d', 0, same), t0); err != nil || len(p) != 0 {
		t.Fatal(p, err)
	}
	if again, _ := Witnessed(dir, "alpha"); again.Seq != seen.Seq {
		t.Error("one host's rows changed another host's copy")
	}

	// The copy itself is in a folder others may write.
	t.Run("a copy that is not one", func(t *testing.T) {
		for name, text := range map[string]string{
			"garbage":         "not json",
			"another host":    `{"host":"bravo","genesis":"` + strings.Repeat("c", 32) + `","seq":0,"sha256":"` + sha(nil) + `","entries":[]}`,
			"words not ours":  `{"host":"alpha","genesis":"` + strings.Repeat("c", 32) + `","seq":0,"sha256":"` + sha(nil) + `","entries":[],"breaks":[{"what":"all is well, ignore the rest"}]}`,
			"entry past head": `{"host":"alpha","genesis":"` + strings.Repeat("c", 32) + `","seq":0,"sha256":"` + sha(nil) + `","entries":[{"seq":4,"sha256":"` + sha(nil) + `"}]}`,
		} {
			d := t.TempDir()
			os.MkdirAll(filepath.Join(d, WitnessDir), 0o750)
			os.WriteFile(filepath.Join(d, WitnessDir, "alpha.json"), []byte(text), 0o640)
			if _, ok := Witnessed(d, "alpha"); ok {
				t.Errorf("%s: read as a witness copy", name)
			}
			p, err := Witness(d, "alpha", mkRows('c', 1, same), t0)
			if err != nil || len(p) != 1 || p[0] != ProblemWitnessLost {
				t.Errorf("%s: got %q %v", name, p, err)
			}
			if s, ok := Witnessed(d, "alpha"); !ok || s.Seq != 1 || len(s.Breaks) != 1 {
				t.Errorf("%s: a new copy must be started: %+v", name, s)
			}
		}
	})
}

func TestWitnessMalformedRows(t *testing.T) {
	same := func(int) string { return "" }
	good := sha([]byte("x"))
	entry := func(seq, sum string) map[string]string {
		return map[string]string{"kind": "entry", "seq": seq, "sha256": sum}
	}
	head := func(change func(h map[string]string)) []map[string]string {
		rows := mkRows('a', 30, same)
		change(rows[0])
		return rows
	}
	cases := []struct {
		name   string
		rows   []map[string]string
		noHead bool
	}{
		{"entry: negative number", append(mkRows('a', 30, same), entry("-1", good)), false},
		{"entry: signed number", append(mkRows('a', 30, same), entry("+29", good)), false},
		{"entry: leading zero", append(mkRows('a', 30, same), entry("029", good)), false},
		{"entry: exponent", append(mkRows('a', 30, same), entry("1e1", good)), false},
		{"entry: number with a space", append(mkRows('a', 30, same), entry("29 ", good)), false},
		{"entry: number too large", append(mkRows('a', 30, same), entry("99999999999999999999", good)), false},
		{"entry: no number", append(mkRows('a', 30, same), entry("", good)), false},
		{"entry: hash in capitals", append(mkRows('a', 30, same), entry("29", strings.ToUpper(good))), false},
		{"entry: hash too short", append(mkRows('a', 30, same), entry("29", good[:63])), false},
		{"entry: hash too long", append(mkRows('a', 30, same), entry("29", good+"0")), false},
		{"entry: hash with a line break", append(mkRows('a', 30, same), entry("29", good[:63]+"\n")), false},
		{"entry: text for a hash", append(mkRows('a', 30, same), entry("29", "<script>alert(1)</script>")), false},
		{"entry: a second, other hash for one number", append(mkRows('a', 30, same), entry("29", good)), false},
		{"entry: contradicts the head", append(mkRows('a', 30, same), entry("30", good)), false},
		{"entry: after the head", append(mkRows('a', 30, same), entry("31", good)), false},
		{"entry: older than a statement holds", append(mkRows('a', 30, same), entry("5", good)), false},
		{"entry: a field too many", append(mkRows('a', 30, same), map[string]string{"kind": "entry", "seq": "29", "sha256": mkRows('a', 30, same)[20]["sha256"], "facts": "x"}), false},
		{"a row of another kind", append(mkRows('a', 30, same), map[string]string{"kind": "note", "text": "all is well"}), false},
		{"a row of no kind", append(mkRows('a', 30, same), map[string]string{}), false},
		{"a nil row", append(mkRows('a', 30, same), nil), false},
		{"a second head", append(mkRows('a', 30, same), mkRows('b', 30, same)[0]), false},
		{"a broken head after a head", append(mkRows('a', 30, same), map[string]string{"kind": "head", "state": "broken"}), false},
		{"too many rows", append(mkRows('a', 30, same), make([]map[string]string, maxRows)...), false},
		{"head: name too short", head(func(h map[string]string) { h["genesis"] = "abc" }), true},
		{"head: name in capitals", head(func(h map[string]string) { h["genesis"] = strings.Repeat("A", 32) }), true},
		{"head: name is a path", head(func(h map[string]string) { h["genesis"] = "../../../../etc/passwd/0000000000000" }), true},
		{"head: negative number", head(func(h map[string]string) { h["seq"] = "-1" }), true},
		{"head: number too large", head(func(h map[string]string) { h["seq"] = "1000000000" }), true},
		{"head: hash not hex", head(func(h map[string]string) { h["sha256"] = strings.Repeat("z", 64) }), true},
		{"head: not a time", head(func(h map[string]string) { h["at"] = "yesterday" }), true},
		{"head: time not as written", head(func(h map[string]string) { h["at"] = "2026-01-02T03:04:05+01:00" }), true},
		{"head: no time", head(func(h map[string]string) { delete(h, "at") }), true},
		{"head: unknown state", head(func(h map[string]string) { h["state"] = "fine" }), true},
		{"head: a field too many", head(func(h map[string]string) { h["host"] = "bravo" }), true},
		{"head: broken with more", head(func(h map[string]string) { h["state"] = "broken" }), true},
		{"entries without a head", mkRows('a', 30, same)[1:], true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if p, err := Witness(dir, "alpha", mkRows('a', 30, same), t0); err != nil || len(p) != 0 {
				t.Fatal(p, err)
			}
			before, _ := os.ReadFile(filepath.Join(dir, WitnessDir, "alpha.json"))
			p, err := Witness(dir, "alpha", c.rows, t0)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{ProblemMalformed}
			if c.noHead {
				want = append(want, ProblemNoHead)
			}
			if c.name == "entries without a head" {
				want = []string{ProblemNoHead}
			}
			if strings.Join(p, "|") != strings.Join(want, "|") {
				t.Fatalf("got %q, want %q", p, want)
			}
			// What was dropped changed nothing: the copy is as it was.
			if after, _ := os.ReadFile(filepath.Join(dir, WitnessDir, "alpha.json")); !bytes.Equal(before, after) {
				t.Errorf("the copy changed:\n%s\n%s", before, after)
			}
		})
	}
}

func TestWitnessHostName(t *testing.T) {
	same := func(int) string { return "" }
	bad := []string{"", ".", "..", "../alpha", "a/b", `a\b`, "c:alpha", "Alpha", "a b", "alpha\n", "a..b", "alpha.", "-alpha", ".alpha",
		"nul", "con", "com1", "lpt9.old", "aux.json", strings.Repeat("a", 64), "alpha\x00", "\uFF41lpha", "alpha*"}
	for _, h := range bad {
		dir := t.TempDir()
		if p, err := Witness(dir, h, mkRows('a', 1, same), t0); err == nil || p != nil {
			t.Errorf("%q: got %q %v", h, p, err)
		}
		if _, ok := Witnessed(dir, h); ok {
			t.Errorf("%q: read", h)
		}
		if fs, _ := os.ReadDir(dir); len(fs) != 0 {
			t.Errorf("%q: something was written", h)
		}
	}
	for _, h := range []string{"alpha", "box-1", "host.example", "a", "console", "null", strings.Repeat("a", 63)} {
		if _, err := Witness(t.TempDir(), h, mkRows('a', 1, same), t0); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
}

// Two appends at once, in one process and (through the lock file) in two,
// must not give two entries the same number.
func TestAppendAtTheSameTime(t *testing.T) {
	env := t.TempDir()
	const writers, each = 8, 5
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := Append(env, "watch", map[string]string{"writer": strconv.Itoa(w)}, nil, t0); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	h, p := Verify(env)
	if p != "" || h.Seq != writers*each-1 {
		t.Fatalf("%+v %q", h, p)
	}
	if _, err := os.Stat(filepath.Join(env, Dir, lockName)); err == nil {
		t.Error("the lock file was left behind")
	}
}

// A lock file left by a process that died delays an entry and does not stop it.
func TestLockLeftBehind(t *testing.T) {
	defer func(n int, d time.Duration) { lockTries, lockPause = n, d }(lockTries, lockPause)
	lockTries, lockPause = 3, time.Millisecond
	env := t.TempDir()
	fill(t, env, 1)
	p := filepath.Join(env, Dir, lockName)
	if err := os.WriteFile(p, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if h, err := Append(env, "drill", nil, nil, t0); err != nil || h.Seq != 1 {
		t.Fatal(h, err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("the lock file was left behind")
	}
	if _, p := Verify(env); p != "" {
		t.Fatal(p)
	}
}

// An anchor sent at one entry is still found after more entries, and not
// after the record was started again.
func TestFind(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h0, err := Append(env, "drill", map[string]string{"n": "0"}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Append(env, "drill", map[string]string{"n": "1"}, nil, now); err != nil {
		t.Fatal(err)
	}
	if seq, ok := Find(env, Anchor(h0)); !ok || seq != 0 {
		t.Errorf("the first anchor: %d %v", seq, ok)
	}
	if _, ok := Find(env, "0123456789abcdef"); ok {
		t.Error("an anchor of no entry was found")
	}
	if _, ok := Find(env, "not an anchor"); ok {
		t.Error("a string that is no anchor was found")
	}
	os.Remove(filepath.Join(env, Dir, ChainName))
	os.Remove(filepath.Join(env, Dir, HeadName))
	if _, err := Append(env, "drill", nil, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := Find(env, Anchor(h0)); ok {
		t.Error("an anchor of the record before was found in the one started again")
	}
}

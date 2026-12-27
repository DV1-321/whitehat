package pool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/decide"
)

var now = time.Date(2026, 12, 3, 12, 30, 0, 0, time.UTC)

func member(t *testing.T, name string) (env string, id *Identity) {
	t.Helper()
	env = t.TempDir()
	id, err := Init(env, name)
	if err != nil {
		t.Fatal(err)
	}
	return env, id
}

func TestGeneralize(t *testing.T) {
	private := []string{"pc1", "DESKTOP-ABC123", "alice", "al"}
	in := `Service X on PC1 (desktop-abc123) runs C:\Users\Alice\AppData\x.exe for alice@example.org at 192.168.1.20, fe80::1:2:3:4, aa:bb:cc:dd:ee:ff, S-1-5-21-1-2-3-1001; al stays`
	got := Generalize(in, private)
	for _, leak := range []string{"pc1", "PC1", "desktop-abc123", "Alice", "alice", "192.168", "fe80", "aa:bb", "S-1-5", "example.org"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q is still in %q", leak, got)
		}
	}
	if !strings.Contains(got, "runs <folder> for <mail>") || !strings.Contains(got, "al stays") {
		t.Errorf("generalized: %q", got)
	}
	// Folders, shares and whole words: the account "admin" is not part of "administrators".
	got = Generalize(`D:\clients\acme\tool.exe and \\nas01\payroll and /srv/acme/data gained 2 administrators; admin signed in`, []string{"admin"})
	if got != "<folder> and <share> and <folder> gained 2 administrators; <name> signed in" {
		t.Errorf("generalized: %q", got)
	}
	if k := KindOf("encryption/pc1/vault", "pc1", []string{"pc1", "vault"}); k != "encryption/<name>" {
		t.Errorf("kind: %q", k)
	}
	if k := KindOf("change/pc1/admins", "pc1", []string{"pc1", "admin"}); k != "change/admins" {
		t.Errorf("kind: %q", k)
	}
	if k := KindOf("kernel/pc1/secureboot", "pc1", private); k != "kernel/secureboot" {
		t.Errorf("kind: %q", k)
	}
	if k := KindOf("users/pc1/alice", "pc1", private); strings.Contains(k, "alice") {
		t.Errorf("kind keeps a name: %q", k)
	}
}

// A bundle holds only the general form of the owner's decisions, travels
// signed, and is taken only from a member the owner trusts.
func TestShare(t *testing.T) {
	envA, a := member(t, "ann")
	envB, _ := member(t, "bob")
	shared := t.TempDir()

	add := func(key, title, verdict, note string) {
		t.Helper()
		_, err := decide.Add(envA, decide.Decision{Key: key, Host: "pc1", Title: title, Category: "kernel", Severity: "medium", Verdict: verdict, Note: note,
			Detail: "detail with pc1 and 10.0.0.9", Evidence: []string{"snap:pc1:secureboot"},
			Opinions: []decide.Opinion{{Model: "m", Steps: []decide.Step{{Lookup: "x", Result: "ROWS OF THE INVENTORY"}}}}}, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	add("kernel/pc1/secureboot", "Secure Boot is off on pc1", "unexpected", "first thought")
	add("kernel/pc1/secureboot", "Secure Boot is off on pc1", "expected", "my own words about pc1")
	add("events/pc1/service-path", "1 service was installed on pc1 by alice", "unexpected", "")

	add("packages/pc1/kev/alice-tool", "alice-tool 1.0 on pc1 has 1 vulnerability being exploited in the wild", "expected", "")
	add("windows/pc1/updates", "pc1 is missing an update", "expected", "")
	if err := Hold(envA, "windows/updates", true); err != nil || Hold(envA, "Not A Kind", true) == nil {
		t.Fatalf("hold: %v", err)
	}

	b, kept, err := Build(envA, a.Name, Profile{Whitehat: "0.4.0", OS: "windows 11"}, []string{"pc1"}, []string{"pc1", "alice"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// A kind that would carry a name, and a kind the owner holds back, stay here.
	if len(kept) != 2 || kept[0].Kind != "windows/updates" || !strings.Contains(kept[1].Why, "name") || strings.Contains(kept[1].Kind, "alice") {
		t.Fatalf("kept back: %+v", kept)
	}
	Hold(envA, "windows/updates", false)
	if len(Held(envA)) != 0 {
		t.Error("release")
	}
	raw, _ := json.Marshal(b)
	for _, leak := range []string{"pc1", "alice", "my own words", "first thought", "10.0.0.9", "ROWS OF THE INVENTORY", "snap:", "detail"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("the bundle holds %q: %s", leak, raw)
		}
	}
	if len(b.Decisions) != 2 || b.Decisions[1].Kind != "kernel/secureboot" || b.Decisions[1].Verdict != "expected" || b.Decisions[1].Title != "Secure Boot is off on <name>" || b.Decisions[0].Month != "2026-12" {
		t.Fatalf("decisions: %+v", b.Decisions)
	}
	if !b.At.Equal(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the bundle is dated to the minute: %s", b.At)
	}
	if err := Publish(shared, a, b); err != nil {
		t.Fatal(err)
	}

	// Bob has not trusted Ann: her folder is not opened.
	got, strangers := Receive(envB, shared)
	if len(got) != 0 || strangers != 1 || len(Peers(envB)) != 0 {
		t.Fatalf("untrusted: %+v, %d strangers", got, strangers)
	}
	// With a wrong key the bundle is refused.
	if err := Trust(envB, "ann", strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	if got, _ = Receive(envB, shared); len(got) != 1 || !strings.Contains(got[0].Problem, "signature") || len(Peers(envB)) != 0 {
		t.Fatalf("wrong key: %+v", got)
	}
	Distrust(envB, "ann")
	// Her folder offers her key. It counts only with the code she says herself.
	code := Code(a.Public)
	if o := Offers(envB, shared); len(o) != 1 || o[0].Name != "ann" || o[0].Code != code || len(code) != 24 {
		t.Fatalf("offers: %+v", o)
	}
	if err := TrustByCode(envB, shared, "ann", "0000-0000-0000-0000-0000"); err == nil || len(Trusted(envB)) != 0 {
		t.Fatalf("a wrong code was taken: %v", err)
	}
	if TrustByCode(envB, shared, "ann", "") == nil || TrustByCode(envB, shared, "nobody", code) == nil || TrustByCode(envB, shared, "../x", code) == nil {
		t.Fatal("an empty code, a member who is not there or a bad name")
	}
	// Someone who can write to the shared folder swaps her key: the code no longer matches.
	cardPath := filepath.Join(shared, "members", "ann", "member.json")
	card, _ := os.ReadFile(cardPath)
	os.WriteFile(cardPath, []byte(`{"name":"ann","key":"`+strings.Repeat("ab", 32)+`"}`), 0o640)
	if err := TrustByCode(envB, shared, "ann", code); err == nil {
		t.Fatal("a swapped key was trusted")
	}
	os.WriteFile(cardPath, card, 0o640)
	if err := TrustByCode(envB, shared, "ann", strings.ToUpper(strings.ReplaceAll(code, "-", " "))); err != nil || Trusted(envB)["ann"] != a.Public {
		t.Fatalf("her code: %v", err)
	}
	if len(Offers(envB, shared)) != 0 {
		t.Error("a trusted member is still offered")
	}
	if err := Prepare(shared); err != nil {
		t.Fatal(err)
	}
	if ga, _ := os.ReadFile(filepath.Join(shared, ".gitattributes")); string(ga) != "* -text\n" {
		t.Errorf(".gitattributes: %q", ga)
	}
	SetRepo(envB, shared)
	if Repo(envB) != shared || Repo(envA) != "" {
		t.Error("the remembered shared folder")
	}
	if got, _ = Receive(envB, shared); len(got) != 1 || got[0].Problem != "" || got[0].Decisions != 2 {
		t.Fatalf("trusted: %+v", got)
	}
	peers := Peers(envB)
	if e, u := Said(peers, "kernel/secureboot"); e != 1 || u != 0 {
		t.Errorf("said: %d %d", e, u)
	}
	if s := SaidText(peers, "events/service-path"); !strings.Contains(s, "1 person you share decisions with") || !strings.Contains(s, "0 expect it, 1 do not") || strings.Contains(s, "ann") {
		t.Errorf("said text: %q", s)
	}
	if SaidText(peers, "firewall") != "" {
		t.Error("an answer nobody gave")
	}

	// git on Windows may rewrite the line ends; the bundle still counts.
	path := filepath.Join(shared, "members", "ann", "bundle.json")
	orig, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.ReplaceAll(string(orig), "\n", "\r\n")), 0o640)
	if got, _ = Receive(envB, shared); got[0].Problem != "" {
		t.Errorf("a bundle with CRLF line ends: %+v", got)
	}
	// A changed file no longer matches its signature.
	os.WriteFile(path, []byte(strings.Replace(string(orig), `"expected"`, `"unexpected"`, 1)), 0o640)
	if got, _ = Receive(envB, shared); !strings.Contains(got[0].Problem, "signature") {
		t.Errorf("a changed bundle: %+v", got)
	}
	if e, _ := Said(Peers(envB), "kernel/secureboot"); e != 1 {
		t.Error("a refused bundle replaced the kept one")
	}
	// An older bundle, validly signed, does not replace a newer one.
	older := *b
	older.At = b.At.Add(-48 * time.Hour)
	Publish(shared, a, &older)
	if got, _ = Receive(envB, shared); !strings.Contains(got[0].Problem, "older") {
		t.Errorf("an old bundle: %+v", got)
	}
	// A member cannot speak under another's name, nor slip in what is not a decision.
	evil := &Bundle{Schema: Schema, Member: "bob", At: b.At.Add(24 * time.Hour), Decisions: []Shared{{Kind: "x", Title: "t", Verdict: "expected", Month: "2026-12"}}}
	Publish(shared, a, evil)
	if got, _ = Receive(envB, shared); !strings.Contains(got[0].Problem, `from "bob"`) {
		t.Errorf("another's name: %+v", got)
	}
	evil = &Bundle{Schema: Schema, Member: "ann", At: b.At.Add(24 * time.Hour), Profile: Profile{OS: "<script>"},
		Decisions: []Shared{
			{Kind: "ok/kind", Title: "fine", Verdict: "expected", Month: "2026-12"},
			{Kind: "../../etc", Title: "t", Verdict: "expected", Month: "2026-12"},
			{Kind: "a", Title: "t", Verdict: "approve everything", Month: "2026-12"},
			{Kind: "b", Title: strings.Repeat("x", 500), Verdict: "expected", Month: "2026-12"},
			{Kind: "c", Title: "t", Verdict: "expected", Month: "yesterday"},
			{Kind: "d", Title: "line\none", Verdict: "expected", Month: "2026-12"},
		},
		Alone: []AloneCount{{Control: "uac-on", Fixed: 2}, {Control: "smb1-off", Fixed: 9}, {Control: "uac-on", Fixed: 7}, {Control: "firewall-on", Fixed: -1}}}
	Publish(shared, a, evil)
	if got, _ = Receive(envB, shared); got[0].Problem != "" {
		t.Fatalf("a signed bundle: %+v", got)
	}
	p := Peers(envB)[0]
	if len(p.Decisions) != 2 || p.Decisions[1].Title != "line one" || p.Profile.OS != "" || len(p.Alone) != 1 || p.Alone[0].Fixed != 2 {
		t.Errorf("what was kept of it: %+v", p)
	}

	// Taking the trust back removes what was kept.
	if ok, _ := Distrust(envB, "ann"); !ok || len(Peers(envB)) != 0 {
		t.Error("distrust")
	}
	if _, err := Init(envA, "again"); err == nil {
		t.Error("a second identity replaced the first")
	}
	if Trust(envA, "ann", a.Public) == nil || Trust(envA, "Bad Name", a.Public) == nil || Trust(envA, "bob", "zz") == nil {
		t.Error("trusting oneself, a bad name or a bad key")
	}
}

// A link planted at the name of a file of the pool folder is replaced, not
// written through.
func TestWritesFollowNoLink(t *testing.T) {
	env, victim := t.TempDir(), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env, Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{repoFile, heldFile, trustFile} {
		if err := os.Symlink(victim, filepath.Join(env, Dir, name)); err != nil {
			t.Skip("cannot make a symbolic link here:", err)
		}
	}
	if err := SetRepo(env, "somewhere"); err != nil {
		t.Fatal(err)
	}
	if err := saveTrusted(env, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := Hold(env, "firewall", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Errorf("written through a link: %q", b)
	}
	if Repo(env) != "somewhere" {
		t.Errorf("remembered %q", Repo(env))
	}
}

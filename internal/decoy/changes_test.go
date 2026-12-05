package decoy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fake stands in for Windows: accounts, the audit setting and the audit
// entries are kept in memory, and every call is noted.
type fake struct {
	accounts map[string]*acct
	auditing bool
	entries  map[string]bool
	calls    []string
	// afterCreate changes the account the moment it is created, to play a
	// Windows that did not do as told.
	afterCreate func(*acct)
	failAudit   bool
	failUnaudit bool
}

type acct struct {
	enabled bool
	groups  int
}

func newFake() *fake { return &fake{accounts: map[string]*acct{}, entries: map[string]bool{}} }

func (f *fake) AccountState(_ context.Context, name string) (bool, bool, int, error) {
	a := f.accounts[name]
	if a == nil {
		return false, false, 0, nil
	}
	return true, a.enabled, a.groups, nil
}

func (f *fake) CreateAccount(_ context.Context, name string) error {
	f.calls = append(f.calls, "create "+name)
	f.accounts[name] = &acct{}
	if f.afterCreate != nil {
		f.afterCreate(f.accounts[name])
	}
	return nil
}

func (f *fake) DeleteAccount(_ context.Context, name string) error {
	f.calls = append(f.calls, "delete "+name)
	delete(f.accounts, name)
	return nil
}

func (f *fake) FileAuditing(context.Context) (bool, error) { return f.auditing, nil }

func (f *fake) SetFileAuditing(_ context.Context, on bool) error {
	f.calls = append(f.calls, map[bool]string{true: "auditing on", false: "auditing off"}[on])
	f.auditing = on
	return nil
}

func (f *fake) AuditFile(_ context.Context, path string) error {
	if f.failAudit {
		return errors.New("denied")
	}
	f.entries[path] = true
	return nil
}

func (f *fake) UnauditFile(_ context.Context, path string) error {
	if f.failUnaudit {
		return errors.New("denied")
	}
	delete(f.entries, path)
	return nil
}

var now = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)

// Load takes only files on a local drive. A share, a device path or a
// relative path would let a tampered list point the collector elsewhere.
func TestLoadRefusesPathsThatAreNotLocal(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Users\dana\Documents\bank-logins.csv`: true,
		`d:/data/passwords-backup.txt`:            true,
		`\\fileserver\share\x.txt`:                false,
		`//fileserver/share/x.txt`:                false,
		`\\?\C:\x.txt`:                            false,
		`\\?\UNC\fileserver\share\x.txt`:          false,
		`\\.\PhysicalDrive0`:                      false,
		`C:x.txt`:                                 false,
		`x.txt`:                                   false,
		`\Windows\x.txt`:                          false,
		`1:\x.txt`:                                false,
		``:                                        false,
		"C:\\a\x00b":                              false,
	} {
		if got := localPath("windows", p); got != want {
			t.Errorf("windows %q: local = %v, want %v", p, got, want)
		}
	}
	for p, want := range map[string]bool{"/root/bank-logins.csv": true, "root/x": false, "//server/share/x": false, `C:\x`: false, "": false} {
		if got := localPath("linux", p); got != want {
			t.Errorf("linux %q: local = %v, want %v", p, got, want)
		}
	}

	// Through Load itself, with paths that are wrong on every platform.
	list := filepath.Join(t.TempDir(), ListName)
	for _, body := range []string{
		`[{"path":"\\\\fileserver\\share\\passwords-backup.txt"}]`,
		`[{"path":"\\\\?\\C:\\x.txt"}]`,
		`[{"path":"\\\\.\\pipe\\x"}]`,
		`[{"path":"relative.txt"}]`,
		`[{"path":""}]`,
		`[{"kind":"account","name":"administrator"}]`,
		`[{"kind":"account","name":"svc_backup","path":"\\\\fileserver\\x"}]`,
		`[{"kind":"account","name":"svc_backup"},{"kind":"account","name":"sqladmin"}]`,
		`[{"kind":"audit-policy"},{"kind":"audit-policy"}]`,
		`[{"kind":"listener","path":"/x"}]`,
	} {
		os.WriteFile(list, []byte(body), 0o644)
		if recs, err := Load(list); err == nil {
			t.Errorf("accepted %s: %+v", body, recs)
		}
		if rows, err := Check(list); err == nil || rows != nil {
			t.Errorf("checked %s", body)
		}
	}
}

// A list written before there were kinds still loads, and the new fields do
// not appear in a list of plain files, so an older whitehat reads it too.
func TestOldListsStillLoad(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(t.TempDir(), ListName)
	added, _, err := Plant(list, dir, now)
	if err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	b, _ := os.ReadFile(list)
	for _, word := range []string{"kind", "audited", "name", "switched_on"} {
		if strings.Contains(string(b), `"`+word+`"`) {
			t.Errorf("a list of plain files holds %q:\n%s", word, b)
		}
	}
	var old []struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(b, &old); err != nil || len(old) != 2 || old[0].Path != added[0].Path {
		t.Errorf("not the old shape: %v %+v", err, old)
	}
	rows, err := Check(list)
	if err != nil || len(rows) != 2 || rows[0]["kind"] != KindFile || rows[0]["audited"] != "false" || rows[0]["status"] != Intact {
		t.Errorf("rows %v %v", rows, err)
	}
}

func TestAccountNames(t *testing.T) {
	ok := regexp.MustCompile(`^[a-z][a-z0-9_]{2,19}$`)
	if len(AccountNames) < 6 {
		t.Errorf("only %d names", len(AccountNames))
	}
	seen := map[string]bool{}
	for _, n := range AccountNames {
		if !ok.MatchString(n) || seen[n] {
			t.Errorf("account name %q", n)
		}
		seen[n] = true
	}
	for _, n := range names {
		if !regexp.MustCompile(`^[a-z0-9.-]+$`).MatchString(n) {
			t.Errorf("file name %q", n)
		}
	}
}

func TestNewAccount(t *testing.T) {
	list := filepath.Join(t.TempDir(), ListName)
	sys := newFake()
	// Only a name from the list, and never one that exists already.
	if err := NewAccount(ctx, list, "administrator", now, sys); err == nil || len(sys.calls) != 0 {
		t.Fatalf("a name outside the list: %v %v", err, sys.calls)
	}
	if err := NewAccount(ctx, list, "svc_backup; Remove-Item x", now, sys); err == nil || len(sys.calls) != 0 {
		t.Fatalf("a name that is a command: %v %v", err, sys.calls)
	}
	sys.accounts["sqladmin"] = &acct{enabled: true, groups: 1}
	if err := NewAccount(ctx, list, "sqladmin", now, sys); err == nil || !strings.Contains(err.Error(), "already exists") || len(sys.calls) != 0 {
		t.Fatalf("an existing account: %v %v", err, sys.calls)
	}
	if recs, _ := Load(list); recs != nil {
		t.Fatalf("a refused account was recorded: %+v", recs)
	}

	if err := NewAccount(ctx, list, "svc_backup", now, sys); err != nil {
		t.Fatal(err)
	}
	recs, _ := Load(list)
	if a := sys.accounts["svc_backup"]; a == nil || a.enabled || a.groups != 0 || Account(recs) != "svc_backup" || len(recs) != 1 {
		t.Fatalf("account %+v, list %+v", a, recs)
	}
	// Nothing about a password is ever written down.
	b, _ := os.ReadFile(list)
	if strings.Contains(strings.ToLower(string(b)), "pass") {
		t.Errorf("the list mentions a password:\n%s", b)
	}
	if err := NewAccount(ctx, list, "helpdesk2", now, sys); err == nil {
		t.Error("a second decoy account was accepted")
	}
	rows, _ := Check(list)
	if len(rows) != 1 || rows[0]["kind"] != KindAccount || rows[0]["name"] != "svc_backup" || AccountIn(rows) != "svc_backup" {
		t.Errorf("rows = %v", rows)
	}
	// A row that calls some other account a decoy is not believed.
	if got := AccountIn([]map[string]string{{"kind": KindAccount, "name": "intruder"}}); got != "" {
		t.Errorf("AccountIn believed %q", got)
	}

	// An account that came out enabled or in a group stays recorded and is
	// reported; one that never appeared is forgotten.
	list = filepath.Join(t.TempDir(), ListName)
	sys = newFake()
	sys.afterCreate = func(a *acct) { a.groups = 1 }
	if err := NewAccount(ctx, list, "ftpuser", now, sys); err == nil || !strings.Contains(err.Error(), "stays recorded") {
		t.Errorf("an account in a group: %v", err)
	}
	if recs, _ := Load(list); Account(recs) != "ftpuser" {
		t.Errorf("list = %+v", recs)
	}
	list = filepath.Join(t.TempDir(), ListName)
	gone := &vanishing{fake: newFake()}
	if err := NewAccount(ctx, list, "printsvc", now, gone); err == nil {
		t.Error("an account that was not created was reported as created")
	}
	if recs, _ := Load(list); recs != nil {
		t.Errorf("list = %+v", recs)
	}
}

// vanishing is a Windows that fails to create the account.
type vanishing struct{ *fake }

func (vanishing) CreateAccount(context.Context, string) error { return errors.New("policy refused") }

// The account's name, with a made-up password, is written into decoy files
// planted after it.
func TestFillerNamesTheAccount(t *testing.T) {
	list := filepath.Join(t.TempDir(), ListName)
	if err := NewAccount(ctx, list, "svc_scan", now, newFake()); err != nil {
		t.Fatal(err)
	}
	added, _, err := Plant(list, t.TempDir(), now)
	if err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	a, _ := os.ReadFile(added[0].Path)
	b, _ := os.ReadFile(added[1].Path)
	line := regexp.MustCompile(`(?m)^[^,\n]+,svc_scan,([0-9a-f]{28})$`)
	ma, mb := line.FindSubmatch(a), line.FindSubmatch(b)
	if ma == nil || mb == nil || strings.Count(string(a), "svc_scan") != 1 {
		t.Fatalf("filler:\n%s", a)
	}
	if string(ma[1]) == string(mb[1]) {
		t.Error("two files hold the same made-up password")
	}
	// Without an account no line names one.
	plain, _ := filler("")
	for _, n := range AccountNames {
		if strings.Contains(string(plain), n) {
			t.Errorf("filler without an account names %s", n)
		}
	}
}

func TestAuditAndRemove(t *testing.T) {
	for _, wasOn := range []bool{false, true} {
		dir := t.TempDir()
		list := filepath.Join(t.TempDir(), ListName)
		sys := newFake()
		sys.auditing = wasOn
		if _, _, err := Audit(ctx, list, now, sys); err == nil {
			t.Fatal("audit without decoy files")
		}
		if err := NewAccount(ctx, list, "svc_sync", now, sys); err != nil {
			t.Fatal(err)
		}
		added, _, _ := Plant(list, dir, now)
		before, _ := os.Stat(added[0].Path)
		audited, failed, err := Audit(ctx, list, now, sys)
		if err != nil || len(audited) != 2 || len(failed) != 0 || !sys.auditing || len(sys.entries) != 2 {
			t.Fatalf("audit: %v %v %v %+v", audited, failed, err, sys)
		}
		recs, _ := Load(list)
		var note *Record
		for i, r := range recs {
			if r.kind() == KindFile && !r.Audited {
				t.Errorf("%s is not marked audited", r.Path)
			}
			if r.kind() == KindAuditPolicy {
				note = &recs[i]
			}
		}
		if note == nil || note.SwitchedOn == wasOn || len(recs) != 4 || !NeedsAdmin(recs) {
			t.Fatalf("auditing was on = %v; list %+v", wasOn, recs)
		}
		// Auditing does not open or change the files.
		if after, _ := os.Stat(added[0].Path); !after.ModTime().Equal(before.ModTime()) {
			t.Error("the decoy changed")
		}
		// A second run notes nothing new and does not flip the note.
		if _, _, err := Audit(ctx, list, now, sys); err != nil {
			t.Fatal(err)
		}
		if again, _ := Load(list); len(again) != 4 {
			t.Errorf("list after a second audit: %+v", again)
		}

		// A changed decoy stays on disk; its audit entry still comes off.
		os.WriteFile(added[1].Path, []byte("encrypted"), 0o600)
		sys.calls = nil
		removed, left, err := Remove(ctx, list, sys)
		if err != nil || len(left) != 1 || len(sys.entries) != 0 || sys.accounts["svc_sync"] != nil {
			t.Fatalf("remove: %v %v %v %+v", removed, left, err, sys)
		}
		// The setting goes back only if whitehat switched it on.
		if sys.auditing != wasOn {
			t.Errorf("auditing was on = %v before and is %v after remove (%v)", wasOn, sys.auditing, sys.calls)
		}
		if wasOn && strings.Contains(strings.Join(sys.calls, ","), "auditing") {
			t.Errorf("the owner's own setting was touched: %v", sys.calls)
		}
		if recs, _ := Load(list); recs != nil {
			t.Errorf("list not emptied: %+v", recs)
		}
	}
}

// Remove deletes only the account whitehat recorded, and only while it is
// still disabled and in no group.
func TestRemoveLeavesAChangedAccount(t *testing.T) {
	for name, change := range map[string]func(*acct){
		"enabled":    func(a *acct) { a.enabled = true },
		"in a group": func(a *acct) { a.groups = 2 },
	} {
		list := filepath.Join(t.TempDir(), ListName)
		sys := newFake()
		sys.accounts["helpdesk2"] = &acct{} // somebody else's, not recorded
		if err := NewAccount(ctx, list, "printsvc", now, sys); err != nil {
			t.Fatal(err)
		}
		change(sys.accounts["printsvc"])
		_, left, err := Remove(ctx, list, sys)
		if err != nil || len(left) != 1 || sys.accounts["printsvc"] == nil || sys.accounts["helpdesk2"] == nil {
			t.Errorf("%s: left %v err %v accounts %v", name, left, err, sys.accounts)
		}
	}
	// What could not be undone stays in the list.
	dir := t.TempDir()
	list := filepath.Join(t.TempDir(), ListName)
	sys := newFake()
	Plant(list, dir, now)
	if _, _, err := Audit(ctx, list, now, sys); err != nil {
		t.Fatal(err)
	}
	sys.failUnaudit = true
	if _, _, err := Remove(ctx, list, sys); err == nil {
		t.Fatal("a failed undo was reported as done")
	}
	recs, _ := Load(list)
	if len(recs) != 2 || !recs[0].Audited {
		t.Errorf("list after a failed undo: %+v", recs)
	}
	for _, r := range recs {
		if _, err := os.Stat(r.Path); err != nil {
			t.Errorf("%s was deleted with its audit entry still on", r.Path)
		}
	}
}

func TestParseAuditpol(t *testing.T) {
	head := "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n"
	line := func(setting string) string {
		return head + "PC,System,File System,{0CCE921D-69AE-11D9-BED3-505054503030}," + setting + ",\r\n"
	}
	for setting, want := range map[string]bool{"Success": true, "Success and Failure": true, "No Auditing": false, "Failure": false} {
		if on, err := parseAuditpol(line(setting)); err != nil || on != want {
			t.Errorf("%s: %v %v", setting, on, err)
		}
	}
	for _, bad := range []string{line("Erfolg"), head, "", "Error 0x00000522 occurred"} {
		if _, err := parseAuditpol(bad); err == nil {
			t.Errorf("understood %q", bad)
		}
	}
	if got := strings.Join(auditpolSet(true), " "); got != "/set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable" {
		t.Error(got)
	}
	if got := strings.Join(auditpolSet(false), " "); !strings.HasSuffix(got, "/success:disable") || strings.Contains(got, "failure") {
		t.Error(got)
	}
}

func TestParseAccountState(t *testing.T) {
	if ex, _, _, err := parseAccountState("absent\r\n"); ex || err != nil {
		t.Error("absent")
	}
	if ex, en, g, err := parseAccountState("present|False|0\r\n"); !ex || en || g != 0 || err != nil {
		t.Error("disabled, no group")
	}
	if ex, en, g, err := parseAccountState("present|True|2"); !ex || !en || g != 2 || err != nil {
		t.Error("enabled, two groups")
	}
	for _, bad := range []string{"", "present", "present|maybe|0", "present|True|x", "Get-LocalUser : error"} {
		if _, _, _, err := parseAccountState(bad); err == nil {
			t.Errorf("understood %q", bad)
		}
	}
}

// The commands take their one value from the environment and hold no place
// where text could be put into them.
func TestCommandsAreFixed(t *testing.T) {
	for name, c := range map[string]string{"state": psAccountState, "create": psCreateAccount, "delete": psDeleteAccount, "audit": psAuditFile, "unaudit": psUnauditFile} {
		if !strings.Contains(c, "$env:WHITEHAT_TARGET") || strings.ContainsAny(c, "%\n") {
			t.Errorf("%s: %s", name, c)
		}
	}
	if !strings.Contains(psCreateAccount, "-Disabled") || strings.Contains(psCreateAccount, "Add-LocalGroupMember") || strings.Contains(psCreateAccount, "Write-") {
		t.Error(psCreateAccount)
	}
	if !strings.Contains(psRule, "'S-1-1-0'") || !strings.Contains(psRule, "::ReadData") || !strings.Contains(psRule, "::Success") {
		t.Error(psRule)
	}
}

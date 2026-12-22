// Package decoy plants and checks decoys: bait that nothing legitimate has a
// reason to touch. There are two kinds. Decoy files have tempting names; one
// that was changed or deleted means something went through that folder:
// ransomware, a wiper, or a person tidying up after themselves. A decoy
// account (Windows) is a disabled local account with a plausible name; a
// sign-in attempt on it means someone is trying names and passwords, or found
// the name in a decoy file.
//
// What keeps it narrow:
//   - a person plants every decoy, on the computer they sit at (whitehat
//     decoy plant, account, audit). Nothing plants them unattended;
//   - planting never overwrites: a file that already exists is left alone, and
//     an account name that already exists is refused;
//   - a decoy holds random filler, never a real password or key. The decoy
//     account's own password is random, made and used once inside the command
//     that creates the account, and never stored, printed or written to a
//     decoy file;
//   - the account is created disabled and in no group, and its name comes
//     from a short compiled-in list (AccountNames);
//   - checking looks only at whether each listed file exists, its size and its
//     change time. No decoy file is read after planting, so a tampered list
//     cannot make whitehat read a secret;
//   - the list holds at most MaxDecoys records, and names only files on a
//     local drive: a network path is refused, so a tampered list cannot make
//     the collector reach for another computer;
//   - the changes "decoy account" and "decoy audit" make to Windows are
//     fixed commands; the only values that reach them (an account name from
//     the compiled-in list, a recorded file path) travel in an environment
//     variable and are never part of the command text. Each change is
//     recorded in the list first, and "decoy remove" undoes exactly what is
//     recorded (see Remove).
//
// What it sees, and where. A changed or deleted decoy file is seen on every
// platform. Someone who only reads or copies a decoy file is seen only on
// Windows, and only where the owner ran "whitehat decoy audit", which switches
// Windows' own File System auditing on and asks it to log reads of the decoy
// files. Sign-in attempts on the decoy account are seen only on Windows, from
// the Security log.
//
// What it cannot see: a read on a computer where "decoy audit" was not run,
// or on Linux and macOS; anything older than the Security log holds; and
// anything done by someone with administrator rights who clears that log,
// switches the auditing off or takes the audit entry off the file. The file
// names and the account names are compiled in and this project is public, so
// a person who has read it knows which names to avoid.
package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
	"whitehat/internal/winps"
)

const (
	// ListName is the file that records what was planted on this host.
	ListName = "decoys.json"
	// MaxDecoys is the most records the list may hold: files, the account and
	// the note about the audit setting together.
	MaxDecoys = 10
)

// Kinds of record. A record without a kind is a file: lists written before
// there were kinds hold only files.
const (
	KindFile    = "file"
	KindAccount = "account"
	// KindAuditPolicy is not a decoy. It is the note of what "decoy audit"
	// found and did to the computer's File System audit setting, kept so that
	// "decoy remove" can put it back.
	KindAuditPolicy = "audit-policy"
)

// names are the decoy files planted in the chosen folder.
var names = []string{"passwords-backup.txt", "bank-logins.csv"}

// FileNames returns the names decoy files are planted under. The collector's
// event query is built from them at compile time.
func FileNames() []string { return append([]string(nil), names...) }

// AccountNames are the only names a decoy account may have: plausible names
// of service and support accounts. The list is compiled in because the
// collector's event query names them, and that query must not change at run
// time. Letters, digits and "_" only.
var AccountNames = []string{"svc_backup", "sqladmin", "helpdesk2", "svc_scan", "ftpuser", "printsvc", "backupadmin", "svc_sync"}

// Record is one line of the list: a planted decoy file, the decoy account, or
// the note about the audit setting.
type Record struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Planted time.Time `json:"planted"`
	// Kind is "" or "file", "account" or "audit-policy".
	Kind string `json:"kind,omitempty"`
	// Name is the decoy account's name (kind account).
	Name string `json:"name,omitempty"`
	// Audited is true for a file that "decoy audit" put an audit entry on.
	Audited bool `json:"audited,omitempty"`
	// SwitchedOn (kind audit-policy) is true when File System auditing was off
	// before "decoy audit" and whitehat switched it on; false when it was on
	// already, and "decoy remove" must leave it alone.
	SwitchedOn bool `json:"switched_on,omitempty"`
}

func (r Record) kind() string {
	if r.Kind == "" {
		return KindFile
	}
	return r.Kind
}

// ListPath is where the list lives on this host: beside whitehat's other
// machine-wide files, outside any user's folders.
func ListPath() string {
	if runtime.GOOS == "windows" {
		// As Windows says it, never as the environment does (see winps).
		pd := winps.ProgramData()
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "whitehat", ListName)
	}
	return filepath.Join("/etc/whitehat", ListName)
}

// localPath reports whether p is an absolute path on a local drive. On
// Windows that is a drive letter, a colon and a separator: a share
// (\\server\share), a device path (\\.\) and a long-path prefix (\\?\) are
// all refused, because looking at one can make Windows sign in to another
// computer. Elsewhere it is a path that starts at the root. A drive letter
// that the owner mapped to a share cannot be told apart from a disk here.
func localPath(goos, p string) bool {
	if p == "" || strings.ContainsRune(p, 0) {
		return false
	}
	if goos != "windows" {
		return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
	}
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' && p[2] != '/' {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}

// plainPath reports whether p is written as whitehat writes a path: in its
// shortest form (no "." or ".." part, no doubled or trailing separator) and
// without a control or formatting character. A list is shown to a person
// before it is trusted (Describe), and such characters could make one path
// look like another on the screen: a carriage return hides what came before
// it, and Windows takes "\.." away before it looks at the rest.
func plainPath(p string) bool {
	for _, r := range p {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return filepath.Clean(p) == p
}

// throughLink reports whether p or a folder above it is a link: a symbolic
// link or a junction. A decoy is planted with administrator rights, and a
// link there would send it to a folder the person did not choose. Junctions
// are reported as links because go.mod says go 1.22 (GODEBUG winsymlink=0);
// other reparse points, such as OneDrive's folders, are not links.
func throughLink(p string) bool {
	for {
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return true
		}
		up := filepath.Dir(p)
		if up == p {
			return false
		}
		p = up
	}
}

// accountName reports whether name is one of AccountNames.
func accountName(name string) bool {
	for _, n := range AccountNames {
		if n == name {
			return true
		}
	}
	return false
}

// Load reads the list. A missing list is not an error: it returns nil. A list
// that holds too many records, a path that is not on a local drive, an
// account name that is not in AccountNames or a kind this version does not
// know is refused whole.
func Load(list string) ([]Record, error) {
	recs, _, err := Shown(list)
	return recs, err
}

// Shown is Load that also returns the SHA-256 of the bytes the records came
// from ("" when there is no list). A person who looks the list over on the
// page approves that sum, and LoadShown takes the list only while it is
// still exactly what they were shown.
func Shown(list string) ([]Record, string, error) {
	b, err := os.ReadFile(list)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	recs, err := parse(list, b)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return recs, hex.EncodeToString(sum[:]), nil
}

// LoadShown reads the list once and returns its records only when its bytes
// still have the SHA-256 a person approved (see Shown).
func LoadShown(list, sum string) ([]Record, error) {
	recs, got, err := Shown(list)
	switch {
	case err != nil:
		return nil, err
	case got == "":
		return nil, fmt.Errorf("there is no decoy list on this computer any more; nothing was changed")
	case !strings.EqualFold(got, sum):
		return nil, fmt.Errorf("the decoy list changed after you looked at it, so nothing was changed. Look at it again before you keep it")
	}
	return recs, nil
}

// parse checks the bytes of a list (see Load).
func parse(list string, b []byte) ([]Record, error) {
	var recs []Record
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("%s: %w", list, err)
	}
	if len(recs) > MaxDecoys {
		return nil, fmt.Errorf("%s lists %d records; at most %d are allowed", list, len(recs), MaxDecoys)
	}
	accounts, policies := 0, 0
	for _, r := range recs {
		switch r.kind() {
		case KindFile:
			if !localPath(runtime.GOOS, r.Path) {
				return nil, fmt.Errorf("%s names a file that is not an absolute path on a local drive; the list is refused", list)
			}
			if !plainPath(r.Path) {
				return nil, fmt.Errorf("%s names a file in a way whitehat never writes one (a \"..\" part, or a character that is not printed); the list is refused", list)
			}
		case KindAccount:
			if accounts++; !accountName(r.Name) || r.Path != "" || accounts > 1 {
				return nil, fmt.Errorf("%s names a decoy account that is not one of whitehat's, or more than one; the list is refused", list)
			}
		case KindAuditPolicy:
			if policies++; r.Path != "" || policies > 1 {
				return nil, fmt.Errorf("%s holds a note about the audit setting that whitehat did not write; the list is refused", list)
			}
		default:
			return nil, fmt.Errorf("%s holds a kind of record this version does not know; the list is refused", list)
		}
	}
	return recs, nil
}

// noteOf is the note beside the list of this computer that holds the SHA-256
// of the list as whitehat last wrote it there (Windows only; see Untrusted).
func noteOf(list string) string { return list + ".sha256" }

func save(list string, recs []Record) error {
	// The list of this computer is kept where only administrators can change
	// it: "decoy remove" deletes what it names and switches auditing off as it
	// says, with administrator rights. Writing it takes those rights.
	own := list == ListPath()
	if own {
		if err := admindir.Ensure(filepath.Dir(list)); err != nil {
			return err
		}
	}
	return write(list, recs, own)
}

// write writes the list, and for the list of this computer (own) the note
// of what was written.
func write(list string, recs []Record, own bool) error {
	if len(recs) == 0 {
		err := os.Remove(list)
		if own {
			os.Remove(noteOf(list))
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(recs, "", " ")
	b = append(b, '\n')
	if err := safefile.Write(list, b, 0o644); err != nil {
		return err
	}
	if own && runtime.GOOS == "windows" {
		sum := sha256.Sum256(b)
		return safefile.Write(noteOf(list), []byte(hex.EncodeToString(sum[:])+"\n"), 0o644)
	}
	return nil
}

// Untrusted says why the list of this computer may not be the one whitehat
// last wrote there, or "" when it is, or when there is none. The list decides
// what "decoy remove" deletes and switches off with administrator rights, and
// what the collector and the live watch take as untouched. So it must be one
// only administrators can change, and on Windows it must also be the one
// whitehat wrote, as its note says: versions before 0.3.52 kept it in a folder
// the person's own account could change, and a list written there, even with
// administrator rights, holds whatever a program running as that person had
// put in it. A list elsewhere than ListPath (a test's) is not judged.
func Untrusted(list string) string {
	if list != ListPath() {
		return ""
	}
	return untrusted(list, admindir.Problem)
}

// untrusted is Untrusted for any list, with problem saying why a file could
// be changed without administrator rights.
func untrusted(list string, problem func(string) string) string {
	if _, err := os.Lstat(list); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if why := problem(list); why != "" {
		return why
	}
	if runtime.GOOS != "windows" {
		return "" // /etc/whitehat always needed root
	}
	note := noteOf(list)
	if _, err := os.Lstat(note); err != nil {
		return "whitehat has no note of writing it; an earlier version did, in a folder your own account could change"
	}
	if why := problem(note); why != "" {
		return "its note " + why
	}
	b, err := os.ReadFile(list)
	if err != nil {
		return "it could not be read: " + err.Error()
	}
	want, err := os.ReadFile(note)
	if err != nil {
		return "its note could not be read: " + err.Error()
	}
	sum := sha256.Sum256(b)
	if !bytes.Equal(bytes.TrimSpace(want), []byte(hex.EncodeToString(sum[:]))) {
		return "it is not the list whitehat last wrote there"
	}
	return ""
}

// Describe says what each record of the list stands for, one line each, for
// a person to look over.
func Describe(recs []Record) []string {
	var out []string
	for _, r := range recs {
		switch r.kind() {
		case KindAccount:
			out = append(out, fmt.Sprintf("decoy account %s, created %s", r.Name, r.Planted.Format("2006-01-02")))
		case KindAuditPolicy:
			how := "it was on already, and is left on"
			if r.SwitchedOn {
				how = "whitehat switched it on, and decoy remove switches it off"
			}
			out = append(out, "File System auditing: "+how)
		default:
			audited := ""
			if r.Audited {
				audited = "; reads audited"
			}
			out = append(out, fmt.Sprintf("decoy file %s, %d bytes, planted %s%s", r.Path, r.Size, r.Planted.Format("2006-01-02"), audited))
		}
	}
	return out
}

// Adopt writes recs as the list, with the rights of whoever runs this: for a
// list that may not be whitehat's own (Untrusted), once a person has looked
// it over. recs must be the records the person was shown (Describe), never
// the file read again: until it is written anew, the old file may still be
// changed by a program running as that person.
func Adopt(list string, recs []Record) error {
	return save(list, recs)
}

// Account returns the name of the recorded decoy account, or "".
func Account(recs []Record) string {
	for _, r := range recs {
		if r.kind() == KindAccount {
			return r.Name
		}
	}
	return ""
}

// AccountIn returns the decoy account named by the rows of a snapshot's
// decoys table, or "". Only a name from AccountNames is accepted: the rows
// are host data, and a host must not be able to excuse an account of its
// choosing by calling it a decoy.
func AccountIn(rows []map[string]string) string {
	for _, r := range rows {
		if r["kind"] == KindAccount && accountName(r["name"]) {
			return r["name"]
		}
	}
	return ""
}

// NeedsAdmin reports whether removing these records undoes a change to
// Windows (an audit entry, the audit setting, the account), which takes
// administrator rights.
func NeedsAdmin(recs []Record) bool {
	for _, r := range recs {
		if r.kind() != KindFile || r.Audited {
			return true
		}
	}
	return false
}

// filler is what a decoy holds: lines that look like saved logins and are
// random. When a decoy account is recorded, one line names it, with a random
// string that was never anybody's password: a person who finds the file and
// tries that line trips the account.
func filler(account string) ([]byte, error) {
	out := []byte("site,username,password\n")
	for i := 0; i < 12; i++ {
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		h := hex.EncodeToString(b)
		if i == 4 && account != "" {
			out = append(out, fmt.Sprintf("this-pc (local admin),%s,%s\n", account, h[8:])...)
			continue
		}
		out = append(out, fmt.Sprintf("portal-%s.example,user%s,%s\n", h[:4], h[4:8], h[8:])...)
	}
	return out, nil
}

// Plant creates the decoy files in dir and adds them to the list. A file that
// already exists is skipped, never overwritten.
func Plant(list, dir string, now time.Time) (added []Record, skipped []string, err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, nil, err
	}
	if !localPath(runtime.GOOS, dir) {
		return nil, nil, fmt.Errorf("%s is not a folder on a local drive; decoys are planted only there", dir)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a folder", dir)
	}
	if runtime.GOOS == "windows" && throughLink(dir) {
		return nil, nil, fmt.Errorf("%s is, or is inside, a link to another folder (a symbolic link or a junction); decoys are planted with administrator rights, so only in a folder reached without one", dir)
	}
	recs, err := Load(list)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if len(recs)+len(added) >= MaxDecoys {
			skipped = append(skipped, p+" (the list is full)")
			continue
		}
		body, err := filler(Account(recs))
		if err != nil {
			return added, skipped, err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			skipped = append(skipped, p+" (already exists or cannot be created)")
			continue
		}
		_, werr := f.Write(body)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			return added, skipped, werr
		}
		st, err := os.Stat(p)
		if err != nil {
			return added, skipped, err
		}
		added = append(added, Record{Path: p, Size: st.Size(), ModTime: st.ModTime().UTC(), Planted: now.UTC()})
	}
	if len(added) == 0 {
		return nil, skipped, nil
	}
	return added, skipped, save(list, append(recs, added...))
}

// Status of one decoy.
const (
	Intact  = "intact"
	Changed = "changed"
	Missing = "missing"
	Unknown = "unreadable"
)

// state compares one record with the file on disk, without opening it.
func state(r Record) (status string, size int64, mod time.Time) {
	st, err := os.Stat(r.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Missing, 0, time.Time{}
	case err != nil:
		return Unknown, 0, time.Time{}
	case st.Size() != r.Size || st.ModTime().Unix() != r.ModTime.Unix():
		return Changed, st.Size(), st.ModTime().UTC()
	}
	return Intact, st.Size(), st.ModTime().UTC()
}

// Check returns one row per record, for the snapshot. Without a list it
// returns nil, nil. A file's row has kind "file" and its status; the
// account's row has kind "account" and its name; the audit note's row has
// kind "audit-policy". Nothing on the computer is asked about the account or
// the audit setting here: the collector only reads.
//
// The rows that are not files carry the status "intact". It says nothing
// about them; it is there because a reader older than the kinds takes every
// row for a file and every other status for a decoy that was touched.
func Check(list string) ([]map[string]string, error) {
	recs, err := Load(list)
	if err != nil || recs == nil {
		return nil, err
	}
	rows := make([]map[string]string, 0, len(recs))
	for _, r := range recs {
		row := map[string]string{"kind": r.kind(), "planted": r.Planted.Format(time.RFC3339)}
		switch r.kind() {
		case KindAccount:
			row["name"], row["status"] = r.Name, Intact
		case KindAuditPolicy:
			row["status"], row["switched_on"] = Intact, strconv.FormatBool(r.SwitchedOn)
		default:
			status, size, mod := state(r)
			row["path"], row["status"], row["planted_size"] = r.Path, status, strconv.FormatInt(r.Size, 10)
			row["audited"] = strconv.FormatBool(r.Audited)
			if status == Intact || status == Changed {
				row["size"], row["mtime"] = strconv.FormatInt(size, 10), mod.Format(time.RFC3339)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// System is what the package needs from the operating system to make and
// undo its changes. Tests replace it; on anything but Windows every call
// fails with a plain refusal.
type System interface {
	// AccountState says whether a local account of that name exists, whether
	// it is enabled, and how many local groups it is a member of.
	AccountState(ctx context.Context, name string) (exists, enabled bool, groups int, err error)
	// CreateAccount creates the account disabled, with a random password that
	// is made and used inside the call and kept nowhere, and takes it out of
	// every local group.
	CreateAccount(ctx context.Context, name string) error
	DeleteAccount(ctx context.Context, name string) error
	// FileAuditing says whether successes are audited for the File System
	// subcategory.
	FileAuditing(ctx context.Context) (on bool, err error)
	SetFileAuditing(ctx context.Context, on bool) error
	// AuditFile puts the audit entry (Everyone, ReadData, Success) on a file;
	// UnauditFile takes exactly that entry off.
	AuditFile(ctx context.Context, path string) error
	UnauditFile(ctx context.Context, path string) error
}

func system(sys System) System {
	if sys == nil {
		return local{}
	}
	return sys
}

// NewAccount creates the decoy account and records it. The caller has checked
// that a person asked, with administrator rights. name must be one of
// AccountNames; a name that already exists on the computer is refused, so
// whitehat never touches an account it did not create.
func NewAccount(ctx context.Context, list, name string, now time.Time, sys System) error {
	sys = system(sys)
	if !accountName(name) {
		return fmt.Errorf("%q is not one of the decoy account names: %s", name, strings.Join(AccountNames, ", "))
	}
	recs, err := Load(list)
	if err != nil {
		return err
	}
	if a := Account(recs); a != "" {
		return fmt.Errorf("a decoy account (%s) is already recorded on this computer; one is enough", a)
	}
	if len(recs) >= MaxDecoys {
		return fmt.Errorf("the decoy list is full (%d records)", MaxDecoys)
	}
	exists, _, _, err := sys.AccountState(ctx, name)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("an account named %s already exists on this computer; whitehat did not create it and leaves it alone. Pick another name", name)
	}
	// Write the record first, so the way back exists even if the next step is
	// interrupted.
	with := append(append([]Record{}, recs...), Record{Kind: KindAccount, Name: name, Planted: now.UTC()})
	if err := save(list, with); err != nil {
		return err
	}
	cerr := sys.CreateAccount(ctx, name)
	exists, enabled, groups, serr := sys.AccountState(ctx, name)
	switch {
	case cerr == nil && serr == nil && exists && !enabled && groups == 0:
		return nil
	case serr == nil && !exists:
		// Nothing was created: forget the record again.
		if err := save(list, recs); err != nil {
			return err
		}
		if cerr == nil {
			cerr = errors.New("Windows reported no error and the account is not there")
		}
		return fmt.Errorf("the account was not created: %w", cerr)
	case serr == nil && !enabled && groups == 0 && sys.DeleteAccount(ctx, name) == nil:
		// It exists as it should and the command still failed: take it away
		// rather than leave half a decoy.
		if err := save(list, recs); err != nil {
			return err
		}
		return fmt.Errorf("the account could not be set up and was deleted again: %w", cerr)
	}
	// It exists and is not as a decoy must be (enabled, or in a group), or it
	// could not be looked at. The record stays, so that "decoy remove" and the
	// owner know about it.
	return fmt.Errorf("the account %s exists but is not disabled and in no group (enabled: %v, groups: %d; %v; %v). It stays recorded. Look at it in Computer Management (lusrmgr.msc), or delete it from a window opened as administrator with: net user %s /delete", name, enabled, groups, cerr, serr, name)
}

// Audit makes Windows log reads of the recorded decoy files: it notes whether
// File System auditing was on, switches it on if it was not, and puts an
// audit entry (Everyone, ReadData, Success) on each decoy file. The caller
// has checked that a person asked, with administrator rights. It returns the
// files that are audited now and the ones that could not be.
func Audit(ctx context.Context, list string, now time.Time, sys System) (audited, failed []string, err error) {
	sys = system(sys)
	recs, err := Load(list)
	if err != nil {
		return nil, nil, err
	}
	files, noted := 0, false
	for _, r := range recs {
		if r.kind() == KindFile {
			files++
		}
		noted = noted || r.kind() == KindAuditPolicy
	}
	if files == 0 {
		return nil, nil, errors.New("no decoy files are recorded on this computer; plant some first: whitehat decoy plant -dir <folder>")
	}
	if !noted {
		if len(recs) >= MaxDecoys {
			return nil, nil, fmt.Errorf("the decoy list is full (%d records), so the audit setting cannot be noted in it", MaxDecoys)
		}
		on, err := sys.FileAuditing(ctx)
		if err != nil {
			return nil, nil, err
		}
		// The note is written before the setting is changed, so "decoy remove"
		// can always put it back.
		recs = append(recs, Record{Kind: KindAuditPolicy, Planted: now.UTC(), SwitchedOn: !on})
		if err := save(list, recs); err != nil {
			return nil, nil, err
		}
		if !on {
			if err := sys.SetFileAuditing(ctx, true); err != nil {
				return nil, nil, fmt.Errorf("File System auditing could not be switched on: %w", err)
			}
		}
	}
	for i, r := range recs {
		if r.kind() != KindFile {
			continue
		}
		if status, _, _ := state(r); status == Missing {
			failed = append(failed, r.Path+" (missing)")
			continue
		}
		// Marked before the entry is made, for the same reason.
		recs[i].Audited = true
		if err := save(list, recs); err != nil {
			return audited, failed, err
		}
		if err := sys.AuditFile(ctx, r.Path); err != nil {
			failed = append(failed, r.Path+" ("+err.Error()+")")
			continue
		}
		audited = append(audited, r.Path)
	}
	return audited, failed, nil
}

// Remove undoes what the list records and forgets it:
//   - the audit entry is taken off every file that has one;
//   - a decoy file that is still exactly as planted is deleted; one that was
//     changed is left on disk for you to look at;
//   - File System auditing is switched off again only if whitehat switched
//     it on;
//   - the decoy account is deleted only if the list records that whitehat
//     created it and it is still disabled and in no group. One that somebody
//     enabled or put in a group is left for you to look at.
//
// A record whose undoing failed stays in the list, and the error says so.
func Remove(ctx context.Context, list string, sys System) (removed, left []string, err error) {
	sys = system(sys)
	recs, err := Load(list)
	if err != nil {
		return nil, nil, err
	}
	var keep []Record
	var failed []string
	fail := func(r Record, what string, err error) {
		keep = append(keep, r)
		failed = append(failed, what+": "+err.Error())
	}
	for _, r := range recs {
		switch r.kind() {
		case KindAccount:
			exists, enabled, groups, err := sys.AccountState(ctx, r.Name)
			switch {
			case err != nil:
				fail(r, "the account "+r.Name+" could not be looked at", err)
			case !exists:
			case enabled || groups > 0:
				left = append(left, fmt.Sprintf("account %s (somebody enabled it or put it in a group; whitehat created it disabled and in none)", r.Name))
			default:
				if err := sys.DeleteAccount(ctx, r.Name); err != nil {
					fail(r, "the account "+r.Name+" could not be deleted", err)
				} else {
					removed = append(removed, "account "+r.Name)
				}
			}
		case KindAuditPolicy:
			if !r.SwitchedOn {
				continue
			}
			if err := sys.SetFileAuditing(ctx, false); err != nil {
				fail(r, "File System auditing could not be switched off again", err)
			} else {
				removed = append(removed, "File System auditing (switched off again)")
			}
		default:
			status, _, _ := state(r)
			if r.Audited && status != Missing {
				if err := sys.UnauditFile(ctx, r.Path); err != nil {
					fail(r, "the audit entry on "+r.Path+" could not be taken off", err)
					continue
				}
			}
			if status == Intact && os.Remove(r.Path) == nil {
				removed = append(removed, r.Path)
			} else if status != Missing {
				left = append(left, r.Path+" ("+status+")")
			}
		}
	}
	if err := save(list, keep); err != nil {
		return removed, left, err
	}
	if len(failed) > 0 {
		return removed, left, fmt.Errorf("not everything could be undone, and what could not stays in the list (run this from a window opened as administrator): %s", strings.Join(failed, "; "))
	}
	return removed, left, nil
}

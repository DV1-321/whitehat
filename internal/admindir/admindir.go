// Package admindir keeps whitehat's machine-wide files where only
// administrators can change them, and tells whether a file there still is
// one of those.
//
// An elevated whitehat reads some of its own files back and acts on them
// with administrator rights: "decoy remove" deletes the files the decoy list
// names and switches auditing off as the list notes, -undo goes by the
// remediation log of a run without an environment folder, and a task that
// could not run notes when it last said so. Whoever can write those files
// decides what those runs do. Windows lets every account make a folder in
// ProgramData, which that account then owns, and whitehat used to make its
// own folder there as whoever ran first, often without administrator rights.
package admindir

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"whitehat/internal/winps"
)

// ErrHeld: another program has the lock (Lock).
var ErrHeld = errors.New("another whitehat is at it right now")

// errNotPrivate: EnsurePrivate could not keep others from reading a folder.
var errNotPrivate = errors.New("it could not be closed to other accounts")

// Dir is whitehat's machine-wide folder: ProgramData\whitehat on Windows,
// as Windows names ProgramData (see winps), or "" when it does not say;
// /var/lib/whitehat elsewhere.
func Dir() string {
	if runtime.GOOS != "windows" {
		return "/var/lib/whitehat"
	}
	pd := winps.ProgramData()
	if pd == "" {
		return ""
	}
	return filepath.Join(pd, "whitehat")
}

// protectedSDDL is the folder as Ensure makes it: owned by Administrators,
// its rules its own (not those of ProgramData), SYSTEM and Administrators
// with full control, Users allowed to read and nothing more. Files made in
// it get the same rules.
const protectedSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// trustedInstaller is the account Windows installs its own files as.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// owners may own a file whitehat acts on with administrator rights.
var owners = map[string]bool{"SY": true, "S-1-5-18": true, "BA": true, "S-1-5-32-544": true, trustedInstaller: true}

// unharmful are the accounts a rule may give write rights to: the owners,
// and two that stand for the owner. CREATOR OWNER only passes rights on to
// whoever makes something in the folder, which is an administrator when
// nobody else may; OWNER RIGHTS is the owner, who is one of those above.
var unharmful = map[string]bool{"CO": true, "S-1-3-0": true, "OW": true, "S-1-3-4": true}

// writes are the rights that change a file or folder or what it holds:
// write data or add a file, append or add a folder, write extended
// attributes, delete what is in it, write attributes, delete, change its
// rules or owner, and the generic all, write and "as much as allowed".
const writes = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000 | 0x02000000

// rights are the two-letter names SDDL gives access rights.
var rights = map[string]uint32{
	"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
	"RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
	"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
	"KA": 0xF003F, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019,
}

// names are the accounts the words name, by their SDDL name.
var names = map[string]string{"BU": "Users", "AU": "Authenticated Users", "WD": "Everyone", "IU": "everyone signed in at the computer",
	"BG": "Guests", "AN": "anonymous sign-ins", "NU": "network sign-ins", "PU": "Power Users", "LS": "Local Service", "NS": "Network Service"}

// unread is said of a rule this check cannot read, which counts against it.
const unread = "it has an access rule this check cannot read"

var (
	// The owner, with the group after it when there is one; what follows is
	// the list of rules, and nothing may stand between.
	ownerRe = regexp.MustCompile(`^O:(S-[0-9-]+|[A-Z]{2})(?:G:(?:S-[0-9-]+|[A-Z]{2}))?`)
	daclRe  = regexp.MustCompile(`^D:([A-Z_]*)((?:\([^()]*\))*)`)
	aceRe   = regexp.MustCompile(`\(([^()]*)\)`)
)

// sddlProblem says, in words, why a file or folder with this security
// descriptor (owner and access rules, in SDDL) is one that someone other
// than an administrator could change, or "" when it is not. What it cannot
// read counts against it.
func sddlProblem(sddl string) string {
	m := ownerRe.FindStringSubmatch(sddl)
	if m == nil {
		return "its owner could not be read"
	}
	if !owners[m[1]] {
		return "it is owned by an account that is not an administrator (" + who(m[1]) + ")"
	}
	sddl = sddl[len(m[0]):]
	d := daclRe.FindStringSubmatchIndex(sddl)
	if d == nil {
		return "its access rules could not be read"
	}
	flags, aces, rest := sddl[d[2]:d[3]], sddl[d[4]:d[5]], sddl[d[1]:]
	if strings.Contains(flags, "NO_ACCESS_CONTROL") {
		return "it has no access rules, so everyone may change it"
	}
	if rest != "" && !strings.HasPrefix(rest, "S:") {
		return unread
	}
	for _, a := range aceRe.FindAllStringSubmatch(aces, -1) {
		f := strings.Split(a[1], ";")
		if len(f) != 6 {
			return unread
		}
		switch f[0] {
		case "D", "OD", "XD":
			continue // a rule that refuses takes nothing away from this check
		case "A", "OA", "XA", "ZA":
		default:
			return unread
		}
		granted, ok := mask(f[2])
		if !ok {
			return unread
		}
		if sid := f[5]; granted&writes != 0 && !owners[sid] && !unharmful[sid] {
			return who(sid) + " may change it"
		}
	}
	return ""
}

// mask reads the rights of one rule: a hexadecimal number or two-letter
// names.
func mask(s string) (uint32, bool) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		n, err := strconv.ParseUint(s[2:], 16, 32)
		return uint32(n), err == nil
	}
	if s == "" || len(s)%2 != 0 {
		return 0, false
	}
	var m uint32
	for i := 0; i < len(s); i += 2 {
		r, ok := rights[s[i:i+2]]
		if !ok {
			return 0, false
		}
		m |= r
	}
	return m, true
}

func who(sid string) string {
	if n, ok := names[sid]; ok {
		return n
	}
	return sid
}

// refused is what an elevated command says about a file it will not act on.
func refused(path, why string) error {
	return fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not act on it with them", path, why)
}

// Trusted returns nil when path is a file only administrators can change, in
// a folder only they can change; else an error that says why not.
func Trusted(path string) error {
	if why := Problem(path); why != "" {
		return refused(path, why)
	}
	return nil
}

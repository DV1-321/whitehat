package restoretest

// What the systems' own files and programs say, read without touching the
// computer. This file has no build tag on purpose: the reading is tested on
// every system. Only the parts that look at the disk (system_*.go) are built
// for one system each.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// fhConfig is what whitehat reads from File History's settings of one
// account (Config1.xml in AppData\Local\Microsoft\Windows\FileHistory\
// Configuration). Windows does not document the file. As it is found on
// computers:
//
//	<DataProtectionUserConfig>
//	  <UserName>, <FriendlyName>, <PCName>, <UserId>
//	  <Library><LibraryName>Documents</LibraryName><Folder>C:\Users\pat\Documents</Folder>...</Library>
//	  <UserFolder>C:\Users\pat\Desktop</UserFolder> ...
//	  <FolderExclude>...</FolderExclude> (folders the owner left out)
//	  <LocalCatalogPath1>, <StagingArea>, <RetentionPolicies>, <DPFrequency>
//	  <DPStatus>ENABLED</DPStatus>
//	  <Target>
//	    <TargetName>, <TargetUrl>E:\</TargetUrl>, <TargetDriveType>
//	    <TargetConfigPath1>pat\PC-1\Configuration\Config1.xml</TargetConfigPath1>
//	    <TargetCatalogPath1>pat\PC-1\Configuration\Catalog1.edb</TargetCatalogPath1>
//	    <TargetBackupStorePath>pat\PC-1\Data</TargetBackupStorePath>
//	  </Target>
//	</DataProtectionUserConfig>
//
// The paths under Target are relative to the FileHistory folder at the top of
// the backup disk: E:\FileHistory\pat\PC-1\Data.
type fhConfig struct {
	Status    string // DPStatus
	TargetURL string
	DriveType string
	StoreRel  string   // TargetBackupStorePath
	Included  []string // the folders of the libraries, and the other folders it copies
	Excluded  []string // the folders it leaves out
}

var errNotFH = errors.New("not File History's settings")

// parseFHConfig reads File History's settings. Elements it does not know are
// passed over.
func parseFHConfig(b []byte) (fhConfig, error) {
	b, err := asUTF8(b)
	if err != nil {
		return fhConfig{}, err
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	// The text is UTF-8 by now, whatever the declaration says.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var r fhReader
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = r.take(tok)
		}
		if err != nil {
			return fhConfig{}, err
		}
	}
	if r.root != "DataProtectionUserConfig" {
		return fhConfig{}, errNotFH
	}
	return r.c, nil
}

// fhReader reads the settings one piece at a time.
type fhReader struct {
	c     fhConfig
	root  string
	stack []*fhElement
}

type fhElement struct {
	name string
	text strings.Builder
}

func (r *fhReader) take(tok xml.Token) error {
	switch t := tok.(type) {
	case xml.StartElement:
		switch {
		case len(r.stack) == 0 && r.root != "":
			return errNotFH // a second element at the top
		case len(r.stack) == 0:
			r.root = t.Name.Local
		case len(r.stack) >= 32:
			return errors.New("File History's settings nest too deep")
		}
		r.stack = append(r.stack, &fhElement{name: t.Name.Local})
	case xml.CharData:
		if len(r.stack) > 0 {
			r.stack[len(r.stack)-1].text.Write(t)
		}
	case xml.EndElement:
		if len(r.stack) == 0 {
			return errNotFH
		}
		e := r.stack[len(r.stack)-1]
		r.stack = r.stack[:len(r.stack)-1]
		parent := ""
		if len(r.stack) > 0 {
			parent = r.stack[len(r.stack)-1].name
		}
		r.c.set(e.name, parent, strings.TrimSpace(e.text.String()))
	}
	return nil
}

// set takes in the text of one element.
func (c *fhConfig) set(name, parent, v string) {
	if v == "" {
		return
	}
	switch {
	case name == "DPStatus" && parent == "DataProtectionUserConfig":
		c.Status = v
	case parent == "Target" && name == "TargetUrl":
		c.TargetURL = v
	case parent == "Target" && name == "TargetDriveType":
		c.DriveType = v
	case parent == "Target" && name == "TargetBackupStorePath":
		c.StoreRel = v
	case name == "Folder" && parent == "Library", name == "UserFolder":
		c.Included = append(c.Included, v)
	case name == "FolderExclude":
		c.Excluded = append(c.Excluded, v)
	}
}

// asUTF8 turns text written as UTF-16 (with its mark) into UTF-8, and drops
// the mark of UTF-8.
func asUTF8(b []byte) ([]byte, error) {
	var big bool
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return b[3:], nil
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		big = true
	default:
		return b, nil
	}
	b = b[2:]
	if len(b)%2 != 0 {
		return nil, errors.New("File History's settings are cut short")
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if big {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
	}
	return []byte(string(utf16.Decode(u))), nil
}

// network says whether File History copies to a network folder.
func (c fhConfig) network() bool {
	return isUNC(c.TargetURL) || strings.EqualFold(c.DriveType, "REMOTE")
}

// off says whether the owner switched File History off.
func (c fhConfig) off() bool { return strings.EqualFold(c.Status, "DISABLED") }

// leftOut says why File History would not copy a file left in folder, or ""
// when it would, or when the settings do not say which folders it copies.
func (c fhConfig) leftOut(folder string) string {
	for _, x := range c.Excluded {
		if within(folder, x) {
			return "File History is set to leave out " + folder + ", where whitehat would leave its test file"
		}
	}
	if len(c.Included) == 0 {
		return ""
	}
	for _, x := range c.Included {
		if within(folder, x) {
			return ""
		}
	}
	return "File History is not set to copy " + folder + ", where whitehat would leave its test file"
}

// fhStore is the folder of File History's copies of one account on the
// backup disk: the FileHistory folder at the top of the disk, then the path
// the settings give. "" when the settings name no usable folder.
func fhStore(url, rel string) string {
	u := winClean(url)
	if u == "" {
		return ""
	}
	r := strings.TrimSpace(strings.ReplaceAll(rel, "/", `\`))
	if a := winClean(r); a != "" {
		return a // written in full
	}
	r = strings.Trim(r, `\`)
	if r == "" || strings.Contains(r, ":") {
		return ""
	}
	return winJoin(u, "FileHistory", r)
}

// fhAlt is the other place the copies may be: the same path without the
// FileHistory folder, straight under the top of the disk. "" when store does
// not begin with that folder.
func fhAlt(store string) string {
	s := winClean(store)
	head := winHead(s)
	if s == "" || head == "" {
		return ""
	}
	rest := strings.TrimPrefix(s[len(head):], `\`)
	first, after, ok := strings.Cut(rest, `\`)
	if !ok || !strings.EqualFold(first, "FileHistory") || after == "" {
		return ""
	}
	return winJoin(head, after)
}

// mirrorRel is where File History keeps the copies of what is in the folder
// of planted, under its own folder: the drive letter without its colon, then
// the path. C:\Users\pat\Documents\x.txt: C\Users\pat\Documents.
func mirrorRel(planted string) string {
	p := winClean(planted)
	if p == "" || isUNC(p) {
		return ""
	}
	dir := winDir(p)
	if len(dir) <= 3 {
		return ""
	}
	return dir[:1] + dir[2:]
}

// copyRe is the name File History gives a copy of the test file: the name
// with the time of the copy in UTC before the extension.
var copyRe = regexp.MustCompile(`(?i)^` + regexp.QuoteMeta(strings.TrimSuffix(FileName, ".txt")) +
	` \(([0-9]{4})_([0-9]{2})_([0-9]{2}) ([0-9]{2})_([0-9]{2})_([0-9]{2}) UTC\)\.txt$`)

// copyTime says whether name is a copy of the test file, and of when.
func copyTime(name string) (time.Time, bool) {
	m := copyRe.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("2006_01_02 15_04_05", m[1]+"_"+m[2]+"_"+m[3]+" "+m[4]+"_"+m[5]+"_"+m[6])
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Windows paths, read the same way on every system.

// winClean is a Windows path on a drive (C:\...) or a network share
// (\\server\share\...), with / read as \, doubled \ and "." taken out. It is
// "" when the path is not one of those, when it climbs up (".."), or when a
// part of it holds a colon.
func winClean(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	var head string
	var rest []string
	switch {
	case strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`):
		return ""
	case strings.HasPrefix(p, `\\`):
		parts := split(p[2:])
		if len(parts) < 2 {
			return ""
		}
		head, rest = `\\`+parts[0]+`\`+parts[1], parts[2:]
		if strings.Contains(head[2:], ":") {
			return ""
		}
	case len(p) >= 2 && letter(p[0]) && p[1] == ':' && (len(p) == 2 || p[2] == '\\'):
		head, rest = p[:2], split(p[2:])
	default:
		return ""
	}
	var out []string
	for _, s := range rest {
		switch {
		case s == ".":
		case s == ".." || strings.Contains(s, ":"):
			return ""
		default:
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		if isUNC(head) {
			return head
		}
		return head + `\`
	}
	return head + `\` + strings.Join(out, `\`)
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, `\`) {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func letter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// winJoin joins parts to a Windows path; "" as winClean.
func winJoin(base string, elem ...string) string {
	return winClean(base + `\` + strings.Join(elem, `\`))
}

// winHead is the drive (C:) or the share (\\server\share) of a clean path.
func winHead(p string) string {
	switch {
	case isUNC(p):
		parts := split(p[2:])
		if len(parts) < 2 {
			return ""
		}
		return `\\` + parts[0] + `\` + parts[1]
	case len(p) >= 2 && letter(p[0]) && p[1] == ':':
		return p[:2]
	}
	return ""
}

// winDir is the folder of a clean path.
func winDir(p string) string {
	head := winHead(p)
	i := strings.LastIndexByte(p, '\\')
	if head == "" || i < len(head) {
		return p
	}
	if i == len(head) {
		return p[:i+1]
	}
	return p[:i]
}

// winBase is the last part of a clean path.
func winBase(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func isUNC(p string) bool { return strings.HasPrefix(strings.ReplaceAll(p, "/", `\`), `\\`) }

// within says whether p is dir or inside it, as Windows compares names.
func within(p, dir string) bool {
	p, dir = strings.ToLower(winClean(p)), strings.ToLower(winClean(dir))
	if p == "" || dir == "" {
		return false
	}
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, `\`)+`\`)
}

// Time Machine.

// tmDest is one destination of "tmutil destinationinfo".
type tmDest struct{ Name, Kind, URL, Mount, ID string }

// parseDestinations reads "tmutil destinationinfo":
//
//	====================================================
//	Name          : Backup Disk
//	Kind          : Local
//	Mount Point   : /Volumes/Backup Disk
//	ID            : 01234567-89AB-CDEF-0123-456789ABCDEF
//	====================================================
//
// A line of = begins each destination.
func parseDestinations(out string) []tmDest {
	var ds []tmDest
	var cur tmDest
	flush := func() {
		if cur.Name != "" || cur.ID != "" {
			ds = append(ds, cur)
		}
		cur = tmDest{}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if strings.HasPrefix(line, "===") {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(strings.TrimPrefix(k, ">")), strings.TrimSpace(v)
		switch k {
		case "Name":
			if cur.Name != "" {
				flush()
			}
			cur.Name = v
		case "Kind":
			cur.Kind = v
		case "URL":
			cur.URL = v
		case "Mount Point":
			cur.Mount = v
		case "ID":
			cur.ID = v
		}
	}
	flush()
	return ds
}

// reachable says whether a backup can be there now: a disk that is plugged
// in, or one on the network, which Time Machine reaches itself. A list that
// says nothing of kinds counts as reachable.
func reachable(ds []tmDest) bool {
	for _, d := range ds {
		if d.Mount != "" || !strings.EqualFold(d.Kind, "Local") {
			return true
		}
	}
	return false
}

// parseLatest is the path "tmutil latestbackup" gives: its last line that is
// an absolute path.
func parseLatest(out string) string {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		if strings.HasPrefix(l, "/") {
			return path.Clean(l)
		}
	}
	return ""
}

// tmBackupTime is when a backup began, from its name: 2026-12-18-101500,
// with .backup, .previous or .inprogress after it on disks of APFS. Time
// Machine names its backups in local time.
func tmBackupTime(p string, loc *time.Location) (time.Time, bool) {
	base := path.Base(strings.TrimRight(p, "/"))
	for _, s := range []string{".backup", ".previous", ".inprogress", ".interrupted"} {
		base = strings.TrimSuffix(base, s)
	}
	base = strings.TrimPrefix(base, "com.apple.TimeMachine.")
	t, err := time.ParseInLocation("2006-01-02-150405", base, loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// backupFolder says whether name is that of a backup's folder.
func backupFolder(name string) bool {
	_, ok := tmBackupTime(name, time.UTC)
	return ok
}

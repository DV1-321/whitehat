package setup

import "strings"

// MaxPath is the longest search path this program will write. Windows allows
// 32,767 characters for one variable; a path anywhere near that is already
// in trouble, and a longer value is left as it is.
const MaxPath = 30000

// PathWith returns a Windows search path (folders separated by ";") with dir
// added at the end, and whether anything changed. A path that already names
// dir, in any letter case, quoted or with a trailing backslash, is returned as
// it stands. Every other entry is kept exactly as it was written, variables
// such as %SystemRoot% included.
func PathWith(path, dir string) (string, bool) {
	dir = cleanEntry(dir)
	if dir == "" || strings.ContainsAny(dir, ";\"") {
		return path, false
	}
	for _, e := range strings.Split(path, ";") {
		if strings.EqualFold(cleanEntry(e), dir) {
			return path, false
		}
	}
	out := dir
	if strings.TrimSpace(path) != "" {
		out = strings.TrimRight(path, "; ") + ";" + dir
	}
	if len(out) > MaxPath {
		return path, false
	}
	return out, true
}

// PathWithout returns the search path with every entry that names dir taken
// out, and whether anything changed. The other entries keep their order and
// their spelling.
func PathWithout(path, dir string) (string, bool) {
	dir = cleanEntry(dir)
	if dir == "" {
		return path, false
	}
	var keep []string
	changed := false
	for _, e := range strings.Split(path, ";") {
		if strings.EqualFold(cleanEntry(e), dir) {
			changed = true
			continue
		}
		keep = append(keep, e)
	}
	if !changed {
		return path, false
	}
	return strings.Join(keep, ";"), true
}

// cleanEntry is one search-path entry without the quotes, spaces and trailing
// backslash that do not change which folder it names.
func cleanEntry(e string) string {
	e = strings.TrimSpace(e)
	e = strings.Trim(e, `"`)
	e = strings.TrimSpace(e)
	if len(e) > 3 {
		e = strings.TrimRight(e, `\/`)
	}
	return e
}

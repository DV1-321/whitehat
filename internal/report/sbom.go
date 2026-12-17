package report

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/safefile"
	"whitehat/internal/sbom"
	"whitehat/internal/snapshot"
)

// SBOMDir is the folder, inside the environment folder, that holds one bill
// of materials for each host: <host>.cdx.json, from its newest inventory.
const SBOMDir = "sbom"

// SBOM is one written bill of materials.
type SBOM struct {
	Host       string
	File       string
	Components int
	Written    bool // false: the file already said the same
}

// SyncSBOM writes the bill of materials of every host of the charter that has
// an inventory (or of the one host named), and leaves a file alone that
// already says the same. Each file replaces the one before it: the folder
// holds what is installed now, not a history.
func SyncSBOM(env, only, version string, now time.Time) ([]SBOM, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []SBOM
	for _, h := range c.Hosts {
		sn := snaps[h.Name]
		if sn == nil || (only != "" && h.Name != only) {
			continue
		}
		b, n, err := sbom.CycloneDX(sn, version)
		if err != nil {
			return out, err
		}
		dir := filepath.Join(env, SBOMDir)
		if err := safefile.MkdirAll(dir, 0o750); err != nil {
			return out, err
		}
		p := filepath.Join(dir, h.Name+".cdx.json")
		s := SBOM{Host: h.Name, File: p, Components: n}
		if old, err := os.ReadFile(p); err != nil || !bytes.Equal(old, b) {
			if err := safefile.Write(p, b, 0o640); err != nil {
				return out, err
			}
			s.Written = true
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

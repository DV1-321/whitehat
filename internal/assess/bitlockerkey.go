package assess

import (
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// BitLocker's recovery key: a drive BitLocker protects asks for it after a
// firmware update, a new board, a TPM reset, or anything that touched how the
// computer starts, an attack included. Without the key the drive stays
// locked, files and all, and no backup of the files helps get Windows going.
//
// The collector reads only whether Windows recorded saving the key to an
// account, and whether that failed (internal/collect, bitlocker_key_backup):
// the key itself is never read. A key printed, saved to a file or kept in a
// password manager leaves no record, so a missing record is low and the
// finding says to answer "I expect this" when the key is kept that way.

// keySavedTo and keyNotSavedTo are the BitLocker Management events of saving
// a recovery key to an account, and of failing to.
var (
	keySavedTo = map[string]string{
		"783": "the domain (Active Directory)", "784": "the domain (Active Directory)",
		"828": "a Microsoft account", "830": "a Microsoft account",
		"845": "a work or school account (Microsoft Entra ID)",
	}
	keyNotSavedTo = map[string]string{
		"785": "the domain (Active Directory)",
		"829": "a Microsoft account", "831": "a Microsoft account",
		"846": "a work or school account (Microsoft Entra ID)", "847": "a work or school account (Microsoft Entra ID)",
	}
)

// bitlockerKey says whether the recovery key of the drives BitLocker protects
// was saved somewhere other than the computer.
func (r *run) bitlockerKey(h charter.Host, s *snapshot.Snapshot) {
	const name = "BitLocker recovery key"
	if s.Platform != "windows" || !s.Has("bitlocker_key_backup") || !s.Has("bitlocker") {
		return // an inventory without these reads, or one collected without administrator rights
	}
	var drives []string
	for _, b := range s.Rows("bitlocker") {
		if b["protection_status"] == "1" && b["drive_letter"] != "" {
			drives = append(drives, b["drive_letter"])
		}
	}
	if len(drives) == 0 {
		return // no drive is protected, so there is no key to keep (the disk checks say so)
	}
	sort.Strings(drives)
	var okAt, badAt time.Time
	var okTo, badTo string
	for _, row := range s.Rows("bitlocker_key_backup") {
		t, err := time.Parse(time.RFC3339Nano, row["last"])
		if err != nil {
			continue
		}
		if to, ok := keySavedTo[row["eventid"]]; ok && t.After(okAt) {
			okAt, okTo = t, to
		}
		if to, ok := keyNotSavedTo[row["eventid"]]; ok && t.After(badAt) {
			badAt, badTo = t, to
		}
	}
	what := strings.Join(drives, ", ")
	ev := []string{r.snapEv(s, "bitlocker"), r.snapEv(s, "bitlocker_key_backup")}
	if s.Has("reach_bitlocker") {
		ev = append(ev, r.snapEv(s, "reach_bitlocker"))
	}
	have := "If you already keep the recovery key somewhere other than this computer (printed, on a USB stick, in a password manager), answer \"I expect this\" and whitehat sets this aside."
	open := "Press Fix this: it opens BitLocker's settings on " + h.Name + ", where \"Back up your recovery key\" saves it to your Microsoft account, to a file on a USB stick, or prints it. Keep it away from this computer. (On Windows Home, the key of Device encryption is kept in the Microsoft account you signed in with: account.microsoft.com, Devices, \"Manage recovery keys\".) " + have
	fixes := []Fix{{"open-settings", "BitLocker"}}
	switch {
	case !badAt.IsZero() && badAt.After(okAt):
		r.add(Finding{
			Key: "encryption/" + h.Name + "/recovery-key-failed", Host: h.Name, Category: "encryption", Severity: bump("medium", h.Criticality, "high"),
			Title: "Windows could not save the BitLocker recovery key of " + h.Name + " to " + badTo,
			Detail: "BitLocker protects " + what + " on " + h.Name + ". On " + badAt.UTC().Format("2006-01-02") + " Windows tried to save the recovery key to " + badTo + " and could not" +
				ifElse(okAt.IsZero(), ", and its log records no other saving of the key.", "; the last time it did save it was "+okAt.UTC().Format("2006-01-02")+", to "+okTo+", and the key may have changed since.") +
				" If BitLocker asks for the key one day (after a firmware update, a new board, or a change to how the computer starts) and nobody has it, the drive stays locked, files and all.",
			Recommendation: open,
			Evidence:       ev,
			Facts:          map[string]string{"failed": badAt.UTC().Format("2006-01-02"), "to": badTo},
			Substance:      []string{"the BitLocker recovery key of " + h.Name + " could not be saved"},
			Fixes:          fixes,
			FixesPartial:   true,
		})
		r.check(h.Name, name, "fail", "saving the key to "+badTo+" failed on "+badAt.UTC().Format("2006-01-02"))
	case okAt.IsZero():
		reach := ""
		for _, row := range s.Rows("reach_bitlocker") {
			if t, err := time.Parse(time.RFC3339Nano, row["first"]); err == nil {
				reach = ", which goes back to " + t.UTC().Format("2006-01-02") + ","
			}
		}
		r.add(Finding{
			Key: "encryption/" + h.Name + "/recovery-key-unsaved", Host: h.Name, Category: "encryption", Severity: bump("low", h.Criticality, "medium"),
			Title: "No record that the BitLocker recovery key of " + h.Name + " was saved anywhere",
			Detail: "BitLocker protects " + what + " on " + h.Name + ", and Windows' BitLocker log" + reach + " records no saving of the recovery key to a Microsoft account, a work account or the domain. " +
				"A key printed or saved to a file leaves no record, so it may well be kept; whitehat cannot tell. If BitLocker asks for the key one day (after a firmware update, a new board, or a change to how the computer starts) and nobody has it, the drive stays locked, files and all.",
			Recommendation: open,
			Evidence:       ev,
			Substance:      []string{"no record that the BitLocker recovery key of " + h.Name + " was saved"},
			Fixes:          fixes,
			FixesPartial:   true,
		})
		r.check(h.Name, name, "fail", "no record of the key being saved to an account")
	default:
		r.check(h.Name, name, "pass", "Windows saved the recovery key to "+okTo+" on "+okAt.UTC().Format("2006-01-02"))
	}
}

func ifElse(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

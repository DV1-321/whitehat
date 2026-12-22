package assess

import (
	"fmt"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

const checkSystemDisk = "encryption: system disk"

// diskSeverity is low for a host whose role in the charter says server, and
// medium for every other. A server that nobody sits at needs somebody to type
// a passphrase, or a chip or network that unlocks it, after every restart, so
// an unencrypted system disk there is a choice more often than an oversight.
// A laptop is where it matters most.
func diskSeverity(h charter.Host) string {
	if roleSaysServer(h) {
		return "low"
	}
	return "medium"
}

func serverNote(h charter.Host) string {
	if roleSaysServer(h) {
		return " The charter gives " + h.Name + " the role of a server. Encrypting a server's system disk means unlocking it after every restart, so this is rated low; if you decided against it, say you expect this."
	}
	return ""
}

// jewelFor names the crown jewel of kind encrypted-volume whose target is one
// of the given names. Such a volume is judged by the crown-jewel check, more
// strictly, and is not reported here a second time.
func (r *run) jewelFor(h charter.Host, targets ...string) string {
	for _, j := range r.in.Charter.JewelsFor(h.Name, "encrypted-volume") {
		t := strings.TrimSuffix(strings.TrimSpace(j.Target), `\`)
		for _, x := range targets {
			if x != "" && strings.EqualFold(t, x) {
				return j.ID
			}
		}
	}
	return ""
}

// windowsSystemDrive says whether the drive Windows runs from is protected by
// BitLocker. The crown-jewel check next to it looks only at the volumes the
// charter lists. "Encrypted, but protection suspended" is a finding of its
// own: Windows leaves a drive that way after some updates, the data is then
// readable with the key that lies on the disk, and one command ends it.
//
// What it does not prove: where the key is kept. A drive unlocked by the TPM
// alone opens for whoever switches the computer on.
func (r *run) windowsSystemDrive(h charter.Host, s *snapshot.Snapshot) {
	const name = checkSystemDisk
	if !r.hardReady(h, s, name) {
		return
	}
	if !s.Has("system_root") {
		r.check(h.Name, name, "skip", "not checked: this inventory is from a collector that does not read which drive Windows runs from; collect again")
		return
	}
	drive := ""
	for _, row := range s.Rows("system_root") {
		if v := strings.TrimSpace(row["data"]); row["name"] == "SystemRoot" && len(v) >= 2 && v[1] == ':' && (v[0]|0x20) >= 'a' && (v[0]|0x20) <= 'z' {
			drive = strings.ToUpper(v[:2])
		}
	}
	if drive == "" {
		r.check(h.Name, name, "skip", "not checked: which drive Windows runs from could not be read")
		return
	}
	if !s.Has("bitlocker") {
		r.check(h.Name, name, "skip", "not checked: the BitLocker state was not collected")
		return
	}
	if id := r.jewelFor(h, drive); id != "" {
		r.check(h.Name, name, "skip", "not judged here: "+drive+" is the crown jewel "+id+" and is judged by that check")
		return
	}
	var row map[string]string
	for _, b := range s.Rows("bitlocker") {
		if strings.EqualFold(b["drive_letter"], drive) {
			row = b
		}
	}
	if row == nil {
		r.check(h.Name, name, "skip", "not checked: BitLocker reported nothing about "+drive+", the drive Windows runs from; check in a PowerShell window opened as administrator with: manage-bde -status "+drive)
		return
	}
	protection, conversion, percent := row["protection_status"], row["conversion_status"], row["percentage_encrypted"]
	ev := []string{r.snapEv(s, "bitlocker"), r.snapEv(s, "system_root")}
	facts := map[string]string{"volume": drive, "protection_status": protection, "conversion_status": conversion}
	switch {
	case protection == "1":
		r.check(h.Name, name, "pass", drive+" (the drive Windows runs from): BitLocker protection on, "+percent+"% encrypted")
	case protection != "0":
		r.check(h.Name, name, "skip", "not checked: BitLocker reported a protection state for "+drive+" that whitehat does not know")
	case conversion == "1":
		r.check(h.Name, name, "fail", drive+" is encrypted, but BitLocker protection is suspended")
		r.harden("D1", Finding{
			Key: "encryption/" + h.Name + "/system-drive-suspended", Host: h.Name, Category: "encryption", Severity: diskSeverity(h),
			Title: "BitLocker is suspended on " + drive + ", the drive " + h.Name + " runs from",
			Detail: drive + " on " + h.Name + " is encrypted (" + percent + "%), but BitLocker's protection is suspended. While it is, the key lies on the disk unprotected, so whoever has the disk can read it as if it were not encrypted. " +
				"Windows suspends protection for some updates and firmware changes and normally resumes it at the next restart; a suspension that stays was set by hand or was left behind." + serverNote(h),
			Recommendation: "On " + h.Name + ", in a PowerShell window opened as administrator: `manage-bde -status " + drive + "` shows the state, and `manage-bde -protectors -enable " + drive + "` or `Resume-BitLocker -MountPoint " + drive + "` resumes protection. Nothing is encrypted anew; it takes a moment.",
			Evidence:       ev,
			Facts:          facts,
			Substance:      []string{"BitLocker suspended on the system drive of " + h.Name},
		})
	case conversion == "0" || conversion == "2" || conversion == "3" || conversion == "4" || conversion == "5":
		state := map[string]string{
			"0": "is not encrypted",
			"2": "is being encrypted (" + percent + "% so far) and is not protected until that is done",
			"3": "is being decrypted (" + percent + "% still encrypted)",
			"4": "is partly encrypted (" + percent + "%), and the encryption is paused",
			"5": "is partly encrypted (" + percent + "%), and a decryption is paused",
		}[conversion]
		r.check(h.Name, name, "fail", drive+" "+state)
		r.harden("D1", Finding{
			Key: "encryption/" + h.Name + "/system-drive", Host: h.Name, Category: "encryption", Severity: diskSeverity(h),
			Title:          "The drive " + h.Name + " runs from (" + drive + ") is not protected by BitLocker",
			Detail:         drive + " on " + h.Name + " " + state + ". Whoever takes the computer or its disk can then read everything on it, the saved passwords of every account included, without signing in." + serverNote(h),
			Recommendation: "On " + h.Name + ", open Settings, Privacy & security, Device encryption (or Control Panel, BitLocker Drive Encryption) and turn it on for " + drive + ". Save the recovery key somewhere that is not this computer before you start. `manage-bde -status " + drive + "` shows the state.",
			Evidence:       ev,
			Facts:          facts,
			Substance:      []string{"the system drive of " + h.Name + " is not protected by BitLocker"},
		})
	default:
		r.check(h.Name, name, "skip", "not checked: BitLocker reported a state for "+drive+" that whitehat does not know")
	}
}

// linuxRootEncryption says whether the root file system of a Linux host is on
// an encrypted (LUKS) volume. The crown-jewel check next to it looks only at
// the volumes the charter lists.
//
// osquery says which device holds "/", which devices are open LUKS volumes,
// and which hold a LUKS header. It does not say which device-mapper volume
// sits on which. So there are three answers it can give for sure:
//   - "/" is itself an open LUKS volume: pass;
//   - "/" is a plain partition with a file system on it, or the host has no
//     LUKS volume at all: fail;
//   - "/" is an LVM logical volume (the collector reads that from the kernel,
//     table root_volume) and every LVM physical volume of the host is an open
//     LUKS volume (LVM on LUKS, what the installers make): pass. A
//     device-mapper volume of another kind (dm-verity, say) is not judged by
//     the physical volumes: it is not on one;
//   - "/" is a device-mapper volume otherwise and the host has a LUKS volume
//     somewhere: not checked, because whether one sits on the other cannot be
//     read. ZFS, a network file system and other layouts likewise.
//
// What it does not prove: a disk that encrypts itself (a self-encrypting
// drive) is not seen and reads as not encrypted.
func (r *run) linuxRootEncryption(h charter.Host, s *snapshot.Snapshot) {
	const name = checkSystemDisk
	if inContainer(h, s) {
		r.check(h.Name, name, "skip", "not judged: this is a container; its disk belongs to the machine it runs on")
		return
	}
	if !r.hardReady(h, s, name) {
		return
	}
	for _, t := range []string{"root_mount", "block_devices"} {
		if _, ok := s.Tables[t]; !ok {
			r.check(h.Name, name, "skip", "not checked: this inventory is from a collector that does not read where the system is stored; collect again")
			return
		}
	}
	for _, t := range []string{"root_mount", "block_devices", "disk_encryption"} {
		if !s.Has(t) {
			r.check(h.Name, name, "skip", "not checked: the table "+t+" was not collected")
			return
		}
	}
	var root map[string]string
	for _, m := range s.Rows("root_mount") {
		if m["path"] == "/" {
			root = m
		}
	}
	if root == nil {
		r.check(h.Name, name, "skip", "not checked: the list of mounts does not name the root file system")
		return
	}
	dev, alias, fs := root["device"], root["device_alias"], strings.ToLower(root["type"])
	switch {
	case fs == "zfs":
		r.check(h.Name, name, "skip", "not checked: the system is on ZFS, whose own encryption osquery does not report; check with: zfs get encryption,keystatus")
		return
	case !strings.HasPrefix(dev, "/dev/"):
		r.check(h.Name, name, "skip", "not checked: the root file system ("+orUnknown(fs)+") is not on a disk device whitehat can follow")
		return
	}
	enc, blk := map[string]map[string]string{}, map[string]map[string]string{}
	luks := false
	for _, d := range s.Rows("disk_encryption") {
		enc[d["name"]] = d
		luks = luks || d["encrypted"] == "1"
	}
	for _, b := range s.Rows("block_devices") {
		blk[b["name"]] = b
		luks = luks || strings.EqualFold(b["type"], "crypto_LUKS")
	}
	uuid := ""
	for _, n := range []string{alias, dev} {
		if b := blk[n]; b != nil && uuid == "" {
			uuid = b["uuid"]
		}
	}
	if id := r.jewelFor(h, dev, alias, uuid); id != "" {
		r.check(h.Name, name, "skip", "not judged here: "+dev+" is the crown jewel "+id+" and is judged by that check")
		return
	}
	for _, n := range []string{alias, dev} {
		if d := enc[n]; d != nil && d["encrypted"] == "1" {
			r.check(h.Name, name, "pass", "the root file system is on "+dev+", an open encrypted volume ("+orUnknown(d["type"])+")")
			return
		}
	}
	mapped := strings.HasPrefix(dev, "/dev/mapper/") || strings.HasPrefix(dev, "/dev/dm-") || strings.HasPrefix(alias, "/dev/dm-")
	// A part of a disk names the disk it is a part of. A software RAID or
	// another stacked device does not, and can have LUKS beneath it.
	part := blk[dev]
	if part == nil {
		part = blk[alias]
	}
	listed := part != nil && part["parent"] != ""
	// LVM on LUKS, which Ubuntu's and Debian's installers make when asked to
	// encrypt: the opened LUKS volume is an LVM physical volume, and the
	// system is on a logical volume. osquery does not say which physical
	// volume a logical volume is on, but when every physical volume of the
	// host is an open encrypted volume, every logical volume is on one.
	var pvs, plainPVs []string
	for n, b := range blk {
		if !strings.EqualFold(b["type"], "LVM2_member") {
			continue
		}
		pvs = append(pvs, n)
		if d := enc[n]; d == nil || d["encrypted"] != "1" {
			plainPVs = append(plainPVs, n)
		}
	}
	sort.Strings(pvs)
	why := ""
	switch {
	case len(blk) == 0:
		r.check(h.Name, name, "skip", "not checked: the host reported no disks")
		return
	case mapped && len(pvs) > 0 && len(plainPVs) == 0:
		// Every logical volume is on encrypted storage. Whether the root volume
		// is a logical volume, and not a device-mapper volume of another kind
		// that sits on a plain partition, is what the collector reads from the
		// kernel.
		const look = "; check with: lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT"
		if _, ok := s.Tables["root_volume"]; !ok {
			r.check(h.Name, name, "skip", "not checked: the root file system is on the volume "+dev+", and this inventory is from a collector that does not read whether that is an LVM volume; collect again")
			return
		}
		if !s.Has("root_volume") {
			r.check(h.Name, name, "skip", "not checked: the table root_volume was not collected")
			return
		}
		kind := ""
		for _, v := range s.Rows("root_volume") {
			if v["device"] != "" && (v["device"] == dev || v["device"] == alias) {
				kind = v["kind"]
			}
		}
		switch kind {
		case "lvm":
			r.check(h.Name, name, "pass", "the root file system is on the LVM logical volume "+dev+", and every LVM physical volume of "+h.Name+" ("+listLimit(pvs, 3)+") is an open encrypted volume, so its logical volumes are on encrypted storage (LVM on LUKS)")
		case "other":
			r.check(h.Name, name, "skip", "not checked: the root file system is on "+dev+", a device-mapper volume that is not an LVM logical volume (dm-verity and RAID look like this). The LVM volumes of "+h.Name+" are on encrypted storage, but what "+dev+" sits on cannot be read from osquery"+look)
		default:
			r.check(h.Name, name, "skip", "not checked: the root file system is on the volume "+dev+", and whether that is an LVM logical volume could not be read from the kernel"+look)
		}
		return
	case !luks:
		why = "no disk or partition of " + h.Name + " holds a LUKS volume, and none is open"
	case !mapped && listed:
		why = "the root file system (" + orUnknown(fs) + ") is written straight onto the partition " + dev + ", with no encrypted volume in between"
	default:
		r.check(h.Name, name, "skip", "not checked: the root file system is on "+dev+", and "+h.Name+" has an encrypted volume, but whether the one sits on the other cannot be read from osquery (RAID on LUKS looks like this, and so does LVM with a physical volume that is not encrypted); check with: lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT")
		return
	}
	r.check(h.Name, name, "fail", "the root file system is not on an encrypted volume: "+why)
	r.harden("D2", Finding{
		Key: "encryption/" + h.Name + "/system-disk", Host: h.Name, Category: "encryption", Severity: diskSeverity(h),
		Title: "The system disk of " + h.Name + " is not encrypted",
		Detail: fmt.Sprintf("The root file system of %s is on %s, and %s. Whoever takes the machine or its disk can read everything on it without signing in: keys, saved passwords, the files of every account. "+
			"One caveat: a disk that encrypts itself (a self-encrypting drive) is not seen from here.", h.Name, dev, why) + serverNote(h),
		Recommendation: "A running system cannot be moved onto LUKS in place: it is set up when the system is installed, or by copying the system to a new encrypted volume. For a machine that leaves the house, plan that for the next reinstall. " +
			"`lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT` shows the layout. If the disk encrypts itself, or you decided against it, say you expect this.",
		Evidence:  []string{r.snapEv(s, "root_mount"), r.snapEv(s, "block_devices"), r.snapEv(s, "disk_encryption")},
		Facts:     map[string]string{"root_device": dev, "file_system": fs},
		Substance: []string{"the system disk of " + h.Name + " is not encrypted"},
	})
}

// macFileVault says whether FileVault is on. osquery gives the state for each
// volume it knows, and the pack does not read which of them the Mac starts
// from, so the check answers only when the volumes agree.
func (r *run) macFileVault(h charter.Host, s *snapshot.Snapshot) {
	const name = checkSystemDisk
	if !r.hardReady(h, s, name) {
		return
	}
	if !s.Has("disk_encryption") {
		r.check(h.Name, name, "skip", "not checked: the disk encryption state was not collected")
		return
	}
	on, off := 0, 0
	for _, d := range s.Rows("disk_encryption") {
		switch strings.ToLower(d["filevault_status"]) {
		case "on":
			on++
		case "off":
			off++
		}
	}
	switch {
	case on == 0 && off == 0:
		r.check(h.Name, name, "skip", "not checked: macOS reported no FileVault state (unknown); check System Settings, Privacy & Security, FileVault")
	case on > 0 && off > 0:
		r.check(h.Name, name, "skip", fmt.Sprintf("not checked: FileVault is on for %s and off for %s, and which one the Mac starts from is not read; check System Settings, Privacy & Security, FileVault", plural(on, "volume", "volumes"), plural(off, "volume", "volumes")))
	case off > 0:
		r.check(h.Name, name, "fail", "FileVault is off")
		r.harden("D3", Finding{
			Key: "encryption/" + h.Name + "/system-disk", Host: h.Name, Category: "encryption", Severity: bump("medium", h.Criticality, "high"),
			Title:          "FileVault is off on " + h.Name,
			Detail:         "macOS reports FileVault as off for every volume of " + h.Name + " it gave a state for. Whoever takes the Mac or its disk can then read everything on it without signing in.",
			Recommendation: "On " + h.Name + ", open System Settings, Privacy & Security, FileVault, and turn it on. Keep the recovery key somewhere that is not this Mac.",
			Evidence:       []string{r.snapEv(s, "disk_encryption")},
			Substance:      []string{"FileVault is off on " + h.Name},
		})
	default:
		r.check(h.Name, name, "pass", "FileVault is on")
	}
}

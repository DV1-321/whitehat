package collect

import (
	"sort"
	"strconv"
	"strings"

	"whitehat/internal/antivirus"
)

// Query is one fixed, reviewed question the collector asks osquery.
// The pack is compiled into the binary: nothing at run time (no config file,
// no model output, no network message) can add or change a query.
type Query struct {
	Name      string            `json:"name"`
	SQL       string            `json:"sql"`
	Platforms []string          `json:"platforms"`
	Tables    []string          `json:"tables"`
	Redact    map[string]string `json:"redact,omitempty"` // column -> "ssh-fingerprint", "program-only", "launch-program" or "drop"
	Why       string            `json:"why"`
	// Post names a fixed cut applied to the answer before it is kept
	// (decoyevents.go); empty for all but the decoy event queries.
	Post string `json:"post,omitempty"`
}

const (
	linux   = "linux"
	windows = "windows"
	darwin  = "darwin"
)

var all = []string{linux, windows, darwin}

// fileMeta builds a UNION ALL query over the file table. Each branch has its
// own path constraint, so osquery only stats the named paths. Only metadata
// columns are selected: the file table never returns contents.
func fileMeta(cols string, conds ...string) string {
	parts := make([]string, len(conds))
	for i, c := range conds {
		parts[i] = "SELECT " + cols + " FROM file WHERE " + c
	}
	return strings.Join(parts, " UNION ALL ") + ";"
}

// registry builds a UNION ALL query that reads named values under exact keys.
func registry(pairs ...[2]string) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = "SELECT key, name, data FROM registry WHERE key = '" + p[0] + "' AND name IN (" + p[1] + ")"
	}
	return strings.Join(parts, " UNION ALL ") + ";"
}

const hklm = `HKEY_LOCAL_MACHINE\`

// Look-back windows for event log queries, in milliseconds.
const (
	days7  = "604800000"
	days30 = "2592000000"
)

// eventCounts counts events with the given numbers in one Windows event log
// channel. The event text never leaves the host.
func eventCounts(channel, ids, ms string) string {
	return "SELECT eventid, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = '" +
		channel + "' AND eventid IN (" + ids + ") AND timestamp = '" + ms + "' GROUP BY eventid;"
}

// antivirusEvents counts, for each antivirus that writes its findings to the
// Windows event log (antivirus.Log), the events with the numbers it uses
// there. A log that is not on the computer adds nothing.
func antivirusEvents(ms string) string {
	var parts []string
	for _, p := range antivirus.Products {
		for _, l := range p.Logs {
			var ids []string
			for _, id := range l.IDs() {
				ids = append(ids, strconv.Itoa(id))
			}
			where := "channel = '" + l.Channel + "' AND eventid IN (" + strings.Join(ids, ",") + ") AND timestamp = '" + ms + "'"
			if pre, wild := strings.CutSuffix(l.Source, "*"); wild {
				where += " AND provider_name LIKE '" + pre + "%'"
			} else if l.Source != "" {
				where += " AND provider_name = '" + l.Source + "'"
			}
			parts = append(parts, "SELECT '"+l.Channel+"' AS channel, provider_name AS source, eventid, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE "+where+" GROUP BY provider_name, eventid")
		}
	}
	return strings.Join(parts, " UNION ALL ") + ";"
}

// logReach asks one event log how far back it goes: its oldest line and how
// many it holds. A log has a fixed size and forgets its oldest lines, so "none
// in 30 days" is true only as far back as this.
func logReach(channel string) string {
	return "SELECT count(*) AS n, min(datetime) AS first FROM windows_eventlog WHERE channel = '" + channel + "';"
}

// fileHistorySQL asks for one file (or, with "", the folder itself) of File
// History's settings folder in every account's profile.
func fileHistorySQL(name string) string {
	p := `\AppData\Local\Microsoft\Windows\FileHistory\Configuration`
	if name != "" {
		p += `\` + name
	}
	return "SELECT f.path, f.mtime FROM users u JOIN file f ON f.path = u.directory || '" + p + `' WHERE u.directory LIKE '_:\%'`
}

const sshLines = "(data LIKE '%Accepted password for %' OR data LIKE '%Failed password for %' OR data LIKE '%Accepted publickey for %')"

const sshKind = "CASE WHEN data LIKE '%Accepted password for %' THEN 'password-accepted' WHEN data LIKE '%Failed password for %' THEN 'password-failed' ELSE 'key-accepted' END AS kind"

const fwValues = "'EnableFirewall','DefaultInboundAction','DoNotAllowExceptions'"

// Pack is every query, for every platform.
var Pack = []Query{
	// --- Self-checks: what osquery itself reports about how it ran.
	{Name: "osquery_info", Platforms: all, Tables: []string{"osquery_info"},
		SQL: "SELECT version, build_platform, extensions FROM osquery_info;",
		Why: "osquery version, and confirms no extensions were loaded"},
	{Name: "osquery_flags", Platforms: all, Tables: []string{"osquery_flags"},
		SQL: "SELECT name, value FROM osquery_flags WHERE name IN ('disable_extensions','enable_tables','disable_tables','disable_database','disable_events','disable_distributed','disable_carver','config_path');",
		Why: "proves the hardening flags were in force during this run"},

	// --- Identity and operating system.
	{Name: "system_info", Platforms: all, Tables: []string{"system_info"},
		SQL: "SELECT hostname, uuid, cpu_brand, cpu_logical_cores, physical_memory, hardware_vendor, hardware_model FROM system_info;",
		Why: "host identity; the hardware UUID detects mixed-up or spoofed snapshots"},
	{Name: "os_version", Platforms: []string{linux, darwin}, Tables: []string{"os_version"},
		SQL: "SELECT name, version, major, minor, patch, build, platform, platform_like, codename, arch FROM os_version;",
		Why: "operating system and release, used to pick the right vulnerability data"},
	{Name: "os_version", Platforms: []string{windows}, Tables: []string{"os_version"},
		SQL: "SELECT name, version, major, minor, patch, build, platform, codename, arch, revision, install_date FROM os_version;",
		Why: "Windows build and update revision, compared with Microsoft's fixed builds"},
	{Name: "windows_build", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "'DisplayVersion','CurrentBuild','UBR','EditionID','InstallationType','ProductName'"}),
		Why: "Windows release name (for example 24H2) to match Microsoft's product names"},
	{Name: "kernel_info", Platforms: all, Tables: []string{"kernel_info"},
		SQL: "SELECT version, arguments, path FROM kernel_info;",
		Why: "running kernel version and boot options (guards the kernel)"},
	{Name: "uptime", Platforms: all, Tables: []string{"uptime"},
		SQL: "SELECT total_seconds FROM uptime;",
		Why: "time since last boot, to tell whether updates that need a restart are active"},
	{Name: "secureboot", Platforms: []string{linux, windows}, Tables: []string{"secureboot"},
		SQL: "SELECT secure_boot, setup_mode FROM secureboot;",
		Why: "Secure Boot protects the boot chain and the kernel"},
	{Name: "secureboot", Platforms: []string{darwin}, Tables: []string{"secureboot"},
		SQL: "SELECT secure_boot, secure_mode, description FROM secureboot;",
		Why: "Secure Boot protects the boot chain and the kernel"},

	// --- Network exposure.
	{Name: "interface_addresses", Platforms: []string{linux, darwin}, Tables: []string{"interface_addresses"},
		SQL: "SELECT interface, address, mask FROM interface_addresses;",
		Why: "which networks the host sits on, including tunnel interfaces"},
	{Name: "interface_addresses", Platforms: []string{windows}, Tables: []string{"interface_addresses"},
		SQL: "SELECT interface, address, mask, friendly_name FROM interface_addresses;",
		Why: "which networks the host sits on, including tunnel interfaces"},
	{Name: "listening_ports", Platforms: all, Tables: []string{"listening_ports", "processes"},
		SQL: "SELECT DISTINCT lp.pid, lp.port, lp.protocol, lp.family, lp.address, p.name AS process, p.path AS process_path FROM listening_ports lp LEFT JOIN processes p USING (pid) WHERE lp.port != 0;",
		Why: "open ports and the programs behind them"},
	{Name: "arp_cache", Platforms: all, Tables: []string{"arp_cache"},
		SQL: "SELECT address, mac, interface FROM arp_cache;",
		Why: "the devices this host has just talked to on its own network, to find ones the charter does not list; nothing is sent to fill the list"},
	// Open connections: which program talks to which address and port at the
	// moment of the collection. Compared with public lists of known attacker
	// addresses (internal/badaddr), and with the listening ports to tell which
	// of them anybody uses. Nothing that was sent or received is read.
	{Name: "connections", Platforms: all, Tables: []string{"process_open_sockets", "processes"},
		SQL: "SELECT DISTINCT s.protocol, s.family, s.local_address, s.local_port, s.remote_address, s.remote_port, s.state, p.name AS process, p.path AS process_path FROM process_open_sockets s LEFT JOIN processes p USING (pid) " +
			"WHERE s.remote_port != 0 AND s.remote_address NOT IN ('', '0.0.0.0', '::', '::1') AND s.remote_address NOT LIKE '127.%' LIMIT 3000;",
		Why: "which program is connected to which address and port right now, to find connections to known attacker addresses and ports that nobody uses; what is sent or received is never read"},

	// --- Host firewalls. Rules and state are read; nothing is ever changed.
	{Name: "firewall_profiles", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry(
			[2]string{hklm + `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`, fwValues},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`, fwValues},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`, fwValues},
			[2]string{hklm + `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`, fwValues},
			[2]string{hklm + `SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile`, fwValues},
			[2]string{hklm + `SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile`, fwValues},
		),
		Why: "whether Windows Firewall is on for each network type, and whether it blocks incoming connections by default"},
	{Name: "firewall_rules", Platforms: []string{windows}, Tables: []string{"windows_firewall_rules"},
		SQL: "SELECT name, app_name, action, protocol, local_ports, remote_addresses, profile_domain, profile_private, profile_public, service_name FROM windows_firewall_rules WHERE enabled = 1 AND direction = 'In';",
		Why: "the active incoming rules of Windows Firewall"},
	{Name: "iptables", Platforms: []string{linux}, Tables: []string{"iptables"},
		SQL: "SELECT chain, policy, target, protocol, src_ip, src_mask, src_port, dst_ip, dst_mask, dst_port, iniface FROM iptables WHERE filter_name = 'filter';",
		Why: "packet filter rules (iptables, and UFW when it uses iptables); empty on hosts that use nftables"},
	{Name: "firewall_files", Platforms: []string{linux}, Tables: []string{"file"},
		SQL: fileMeta("path, mtime",
			"path = '/etc/ufw/ufw.conf'",
			"path = '/etc/nftables.conf'",
			"path = '/etc/firewalld/firewalld.conf'",
			"path = '/etc/iptables/rules.v4'"),
		Why: "which firewall tools are set up (UFW, nftables, firewalld); contents are never read"},
	{Name: "mac_firewall", Platforms: []string{darwin}, Tables: []string{"alf"},
		SQL: "SELECT global_state, stealth_enabled, logging_enabled, allow_signed_enabled FROM alf;",
		Why: "whether the macOS application firewall is on"},

	// --- Windows logs and malware-scan records. Only counts and dates of a
	// fixed list of event numbers are read, never the events themselves. The
	// exceptions: new_services needs the service's program path,
	// ssh_sources the address a sign-in came from, and decoy_reads and
	// decoy_signins a few fixed fields of the events about this computer's
	// decoys (decoyevents.go).
	{Name: "events_defender", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("Microsoft-Windows-Windows Defender/Operational", "1006,1015,1116,1117,1118,1119,1123,1124,5001,5010,5012", days30),
		Why: "how often Microsoft Defender found malware, had its protection turned off, or kept a program from changing protected folders (ransomware protection, or what it would have kept in audit mode) in the last 30 days"},
	// Backups. Of each log only counts and dates of a fixed list of event
	// numbers are read.
	{Name: "backup_events", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT eventid, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = 'Microsoft-Windows-Backup' AND eventid IN (4,5) GROUP BY eventid;",
		Why: "when Windows Backup last finished or failed"},
	{Name: "restore_points", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT eventid, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = 'Application' AND eventid IN (8193,8194) AND provider_name LIKE '%Restore%' AND timestamp = '" + days30 + "' GROUP BY eventid;",
		Why: "restore points made or failed in the last 30 days (System Restore keeps earlier versions of files and settings)"},
	{Name: "bitlocker_key_backup", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT eventid, count(*) AS n, max(datetime) AS last FROM windows_eventlog WHERE channel = 'Microsoft-Windows-BitLocker/BitLocker Management' AND eventid IN (783,784,785,828,829,830,831,845,846,847) GROUP BY eventid;",
		Why: "whether Windows saved a BitLocker recovery key to a Microsoft account, a work account or the domain, and whether that failed; the key itself is never read"},
	{Name: "reach_bitlocker", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: logReach("Microsoft-Windows-BitLocker/BitLocker Management"),
		Why: "how far back BitLocker's log goes"},
	// A wildcard in the middle of a path finds nothing on Windows, so each
	// account's own folder comes from the users table.
	{Name: "file_history", Platforms: []string{windows}, Tables: []string{"users", "file"},
		SQL: fileHistorySQL("Config1.xml") + " UNION ALL " + fileHistorySQL("Catalog1.edb") + " UNION ALL " + fileHistorySQL("") + ";",
		Why: "whether File History is set up for an account and when it last wrote its list of saved files; nothing is opened"},
	{Name: "onedrive_folders", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: "SELECT key, name, CASE WHEN data LIKE '%OneDrive%' THEN 'onedrive' ELSE 'local' END AS place FROM registry WHERE key LIKE 'HKEY_USERS\\%\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders' AND name IN ('Personal','Desktop','My Pictures');",
		Why: "whether Documents, Desktop and Pictures are kept in OneDrive, which keeps a copy online; only that is kept, not the folder's path"},
	{Name: "ransomware_protection", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry(
			[2]string{hklm + `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`, "'EnableControlledFolderAccess'"},
			[2]string{hklm + `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`, "'EnableControlledFolderAccess'"},
		),
		Why: "whether Windows' ransomware protection (Controlled folder access) is on, off, or only noting what it would block"},
	{Name: "events_security", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("Security", "1102,4625,4720,4732,4740", days7),
		Why: "failed sign-ins, new accounts, new group members and a cleared security log in the last 7 days"},
	{Name: "events_system", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("System", "41,104,6008", days30),
		Why: "cleared event logs and unexpected shutdowns in the last 30 days"},
	{Name: "events_application", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT provider_name, eventid, count(*) AS n, max(datetime) AS last FROM windows_eventlog WHERE channel = 'Application' AND eventid IN (1000,1002) AND timestamp = '" + days7 + "' GROUP BY provider_name, eventid;",
		Why: "program crashes and hangs in the last 7 days"},
	{Name: "new_services", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT data, count(*) AS n, max(datetime) AS last FROM windows_eventlog WHERE channel = 'System' AND eventid = 7045 AND timestamp = '" + days30 + "' GROUP BY data;",
		Why: "services installed in the last 30 days and the program each one runs; a new service is a common way for malware to survive a restart"},
	{Name: "ssh_signins", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT " + sshKind + ", count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = 'OpenSSH/Operational' AND timestamp = '" + days30 + "' " +
			"AND " + sshLines + " GROUP BY kind " +
			"UNION ALL SELECT 'log-start' AS kind, count(*) AS n, min(datetime) AS first, max(datetime) AS last FROM windows_eventlog WHERE channel = 'OpenSSH/Operational';",
		Why: "how many SSH sign-ins of the last 30 days used a password and how many a key, and how far back the server's log goes (it is small and forgets quickly on a busy server); the lines are counted on the host, no account name is read"},
	// The address is the last " from <address> port <number>" of the line: the
	// account name comes before it, so a made-up name cannot put another
	// address in its place.
	{Name: "ssh_sources", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT " + sshKind + ", regex_match(data, '.* from ([0-9A-Fa-f:.]+) port [0-9]+', 1) AS source, count(*) AS n, max(datetime) AS last FROM windows_eventlog WHERE channel = 'OpenSSH/Operational' AND timestamp = '" + days30 + "' " +
			"AND " + sshLines + " GROUP BY kind, source ORDER BY n DESC LIMIT 200;",
		Why: "which addresses the SSH sign-ins of the last 30 days came from and how many from each, so that they can be matched to the hosts of the charter; the address is cut out of each line on the host, the account name is not read"},
	{Name: "reach_defender", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: logReach("Microsoft-Windows-Windows Defender/Operational"),
		Why: "how far back Microsoft Defender's log goes, so that \"none in 30 days\" is said only when the log holds 30 days"},
	{Name: "reach_security", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: logReach("Security"),
		Why: "how far back the Security log goes; on a busy computer it can hold less than the 7 days the sign-in count asks about"},
	{Name: "reach_system", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: logReach("System"),
		Why: "how far back the System log goes"},
	{Name: "reach_application", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: logReach("Application"),
		Why: "how far back the Application log goes"},
	// Decoys (whitehat decoy). These two read whole events, and the collector
	// cuts them down before the snapshot is written: see decoyevents.go.
	{Name: "decoy_reads", Platforms: []string{windows}, Tables: []string{"windows_eventlog"}, Post: postDecoyReads,
		SQL: decoyReadsSQL(days30),
		Why: "who read a decoy file in the last 30 days, where the owner switched that auditing on (whitehat decoy audit); kept are the time, the decoy's path, the program and its process number, the kind of access and the reading account's number. Not run when no decoy file is recorded"},
	{Name: "decoy_signins", Platforms: []string{windows}, Tables: []string{"windows_eventlog"}, Post: postDecoySignIns,
		SQL: decoySignInsSQL(days30),
		Why: "sign-in attempts on the decoy account, and its being enabled or changed, in the last 30 days; kept are the time, the event number, the address it came from, the kind of sign-in and the reason it failed. Not run when no decoy account is recorded"},
	{Name: "malwarebytes_records", Platforms: []string{windows}, Tables: []string{"file"},
		SQL: fileMeta("path, mtime, size",
			`path LIKE 'C:\ProgramData\Malwarebytes\MBAMService\RtpDetections\%'`,
			`path LIKE 'C:\ProgramData\Malwarebytes\MBAMService\ArwDetections\%'`,
			`path LIKE 'C:\ProgramData\Malwarebytes\MBAMService\AeDetections\%'`,
			`path LIKE 'C:\ProgramData\Malwarebytes\MBAMService\MwacDetections\%'`,
			`path LIKE 'C:\ProgramData\Malwarebytes\MBAMService\ScanResults\%'`),
		Why: "when Malwarebytes last scanned and how many detections it recorded; the records are counted, never opened"},
	{Name: "events_antivirus", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: antivirusEvents(days30),
		Why: "how often an antivirus that writes its findings to the Windows event log (Kaspersky, Symantec, Sophos) found something harmful, removed it, could not remove it, or had its protection turned off, in the last 30 days"},

	// --- Programs that start by themselves. This is the most common way for an
	// intruder to keep access after a restart. Arguments are never kept: a
	// command line can hold a password.
	{Name: "startup_items", Platforms: []string{windows, darwin}, Tables: []string{"startup_items"},
		SQL: "SELECT name, path, type, source, status, username FROM startup_items;",
		Why: "programs that start at boot or sign-in (Run keys, Startup folders, login items); arguments are not read"},
	{Name: "launch_items", Platforms: []string{darwin}, Tables: []string{"launchd"},
		SQL:    "SELECT label, path, COALESCE(program, '') || char(9) || COALESCE(program_arguments, '') AS program, run_at_load, disabled, username FROM launchd WHERE path NOT LIKE '/System/%';",
		Redact: map[string]string{"program": "launch-program"},
		Why:    "the launch agents and daemons of a Mac that are not Apple's own, and the program or script each one starts; arguments are dropped. The list of startup items names only the agent's file"},
	{Name: "scheduled_tasks", Platforms: []string{windows}, Tables: []string{"scheduled_tasks"},
		SQL:    "SELECT name, path, action, enabled, hidden FROM scheduled_tasks;",
		Redact: map[string]string{"action": "program-only"},
		Why:    "scheduled tasks and the program each one runs; the action is cut down to the program, its arguments are dropped"},
	{Name: "crontab", Platforms: []string{linux}, Tables: []string{"crontab"},
		SQL:    "SELECT event, minute, hour, day_of_month, month, day_of_week, command, path FROM crontab;",
		Redact: map[string]string{"command": "program-only"},
		Why:    "cron jobs and the program each one runs; the command is cut down to the program, its arguments are dropped"},

	// --- Accounts.
	{Name: "users", Platforms: []string{linux, darwin}, Tables: []string{"users"},
		SQL: "SELECT uid, gid, username, directory, shell FROM users;",
		Why: "local accounts"},
	{Name: "users", Platforms: []string{windows}, Tables: []string{"users"},
		SQL: "SELECT uid, username, type, directory FROM users;",
		Why: "local accounts"},
	{Name: "admins", Platforms: []string{linux}, Tables: []string{"users", "groups", "user_groups"},
		SQL: "SELECT u.username, g.groupname FROM user_groups ug JOIN users u ON u.uid = ug.uid JOIN groups g ON g.gid = ug.gid WHERE g.groupname IN ('sudo','wheel','admin');",
		Why: "who can become root"},
	{Name: "admins", Platforms: []string{darwin}, Tables: []string{"users", "groups", "user_groups"},
		SQL: "SELECT u.username, g.groupname FROM user_groups ug JOIN users u ON u.uid = ug.uid JOIN groups g ON g.gid = ug.gid WHERE g.groupname = 'admin';",
		Why: "who can administer the Mac"},
	{Name: "admins", Platforms: []string{windows}, Tables: []string{"users", "groups", "user_groups"},
		SQL: "SELECT u.username, g.groupname FROM user_groups ug JOIN users u ON u.uid = ug.uid JOIN groups g ON g.gid = ug.gid WHERE g.group_sid = 'S-1-5-32-544';",
		Why: "members of the local Administrators group"},
	// When each account last used the computer, to find administrator
	// accounts nobody uses. Windows notes the time it last loaded an
	// account's profile; Linux and macOS keep a log of sign-ins.
	{Name: "profile_loads", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: "SELECT key, name, data FROM registry WHERE key LIKE 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%' AND name IN ('ProfileImagePath','LocalProfileLoadTimeLow','LocalProfileLoadTimeHigh','LocalProfileUnloadTimeLow','LocalProfileUnloadTimeHigh','ProfileLoadTimeLow','ProfileLoadTimeHigh');",
		Why: "when each account's profile was last loaded or unloaded, that is, when the account last used this computer"},
	{Name: "signins", Platforms: []string{linux, darwin}, Tables: []string{"last"},
		SQL: "SELECT username, count(*) AS n, min(time) AS first, max(time) AS last FROM last WHERE type = 7 AND username != '' GROUP BY username " +
			"UNION ALL SELECT '' AS username, count(*) AS n, min(time) AS first, max(time) AS last FROM last;",
		Why: "how many times each account signed in and when it last did, from the system's sign-in log, and how far back that log goes (the line without an account); where they came from is not kept"},

	// --- Linux software, kernel and secrets metadata.
	{Name: "deb_packages", Platforms: []string{linux}, Tables: []string{"deb_packages"},
		SQL: "SELECT name, version, source, arch, status FROM deb_packages;",
		Why: "installed Debian/Ubuntu/Proxmox packages, matched against advisories"},
	{Name: "rpm_packages", Platforms: []string{linux}, Tables: []string{"rpm_packages"},
		SQL: "SELECT name, version, release, epoch, arch FROM rpm_packages;",
		Why: "installed RPM packages (inventory only in this version)"},
	{Name: "kernel_modules", Platforms: []string{linux}, Tables: []string{"kernel_modules"},
		SQL: "SELECT name, size, used_by, status FROM kernel_modules;",
		Why: "loaded kernel modules"},
	{Name: "sysctl", Platforms: []string{linux}, Tables: []string{"system_controls"},
		SQL: "SELECT name, current_value FROM system_controls WHERE name IN ('kernel.kptr_restrict','kernel.dmesg_restrict','kernel.unprivileged_bpf_disabled','kernel.yama.ptrace_scope','kernel.randomize_va_space','kernel.kexec_load_disabled','kernel.perf_event_paranoid','fs.protected_symlinks','fs.protected_hardlinks','fs.protected_fifos','fs.protected_regular','fs.suid_dumpable','net.core.bpf_jit_harden','net.ipv4.tcp_syncookies','net.ipv4.ip_forward');",
		Why: "kernel hardening settings"},
	{Name: "services", Platforms: []string{linux}, Tables: []string{"systemd_units"},
		SQL: "SELECT id, active_state, sub_state, unit_file_state FROM systemd_units WHERE id LIKE '%.service';",
		Why: "which services run, including tunnel services"},
	{Name: "key_files", Platforms: []string{linux}, Tables: []string{"file"},
		SQL: fileMeta("path, uid, gid, mode, size, type, mtime",
			"path LIKE '/etc/ssh/ssh_host_%_key'",
			"path = '/etc/wireguard'",
			"path LIKE '/etc/wireguard/%'",
			"path = '/var/lib/tailscale/tailscaled.state'",
			"path = '/etc/shadow'",
			"path = '/etc/gshadow'",
			"path LIKE '/root/.ssh/%'"),
		Why: "owner and permissions of private keys and password hashes; contents are never read"},
	{Name: "authorized_keys", Platforms: []string{linux}, Tables: []string{"users", "authorized_keys"},
		SQL:    "SELECT u.username, ak.uid, ak.algorithm, ak.key, ak.comment, ak.key_file FROM users u JOIN authorized_keys ak USING (uid);",
		Redact: map[string]string{"key": "ssh-fingerprint"},
		Why:    "who can log in with SSH keys; public keys are reduced to fingerprints"},
	{Name: "disk_encryption", Platforms: []string{linux}, Tables: []string{"disk_encryption"},
		SQL: "SELECT name, uuid, encrypted, type, encryption_status FROM disk_encryption WHERE name NOT LIKE '/dev/loop%' AND name NOT LIKE '/dev/ram%';",
		Why: "which disks are encrypted"},
	// Where the system itself is stored, to say whether that is encrypted. Only
	// the one mount "/" is asked for, and of a disk its name, the disk it is a
	// part of and what it holds; no label, which a person chooses.
	{Name: "root_mount", Platforms: []string{linux}, Tables: []string{"mounts"},
		SQL: "SELECT device, device_alias, path, type FROM mounts WHERE path = '/';",
		Why: "which device the system itself is stored on, and with which file system"},
	{Name: "block_devices", Platforms: []string{linux}, Tables: []string{"block_devices"},
		SQL: "SELECT name, parent, type, uuid FROM block_devices WHERE name NOT LIKE '/dev/loop%' AND name NOT LIKE '/dev/ram%';",
		Why: "the disks and their parts, and which of them holds an encrypted (LUKS) volume"},
	// Whether updates install themselves, and when that last ran. Of the log
	// only the time it was last written is read.
	{Name: "update_timers", Platforms: []string{linux}, Tables: []string{"systemd_units"},
		SQL: "SELECT id, active_state, sub_state, unit_file_state FROM systemd_units WHERE id IN ('apt-daily.timer','apt-daily-upgrade.timer','dnf-automatic.timer','dnf-automatic-install.timer','dnf5-automatic.timer');",
		Why: "whether the timers that install updates by themselves are running"},
	// Backups on Linux: the timers of the common backup tools, and the
	// snapshot folders of Timeshift and Snapper. Folder names and dates only.
	{Name: "backup_timers", Platforms: []string{linux}, Tables: []string{"systemd_units"},
		SQL: "SELECT id, active_state, sub_state, unit_file_state FROM systemd_units WHERE id LIKE '%.timer' AND (id LIKE '%backup%' OR id LIKE '%restic%' OR id LIKE '%borg%' OR id LIKE '%timeshift%' OR id LIKE '%snapper%' OR id LIKE '%duplicity%' OR id LIKE '%deja-dup%' OR id LIKE '%rsnapshot%' OR id LIKE '%kopia%');",
		Why: "whether a backup tool is set to run by itself"},
	{Name: "backup_snapshots", Platforms: []string{linux}, Tables: []string{"file"},
		SQL: fileMeta("path, mtime, type",
			"path LIKE '/timeshift/snapshots/%'",
			"path LIKE '/run/timeshift/backup/timeshift/snapshots/%'",
			"path LIKE '/.snapshots/%'"),
		Why: "when Timeshift or Snapper last saved a snapshot, from the dates of their snapshot folders; nothing in them is read"},
	{Name: "update_log", Platforms: []string{linux}, Tables: []string{"file"},
		SQL: fileMeta("path, mtime", "path = '/var/log/unattended-upgrades/unattended-upgrades.log'"),
		Why: "when automatic updates last ran, from the time their log was last written; the log is never opened"},
	{Name: "docker_containers", Platforms: []string{linux, darwin}, Tables: []string{"docker_containers"},
		SQL: "SELECT id, name, image, image_id, state, status, privileged, readonly_rootfs FROM docker_containers;",
		Why: "containers, and whether any run privileged"},
	{Name: "docker_images", Platforms: []string{linux, darwin}, Tables: []string{"docker_images"},
		SQL: "SELECT id, created, size_bytes, tags FROM docker_images;",
		Why: "container images on the host"},
	{Name: "apt_metadata", Platforms: []string{linux}, Tables: []string{"file"},
		SQL: fileMeta("path, mtime",
			"path = '/var/lib/apt/lists'",
			"path = '/var/lib/apt/lists/partial'",
			"path = '/var/lib/apt/periodic/update-success-stamp'",
			"path = '/var/lib/apt/periodic/update-stamp'",
			"path = '/var/lib/pve-manager/pkgupdates'",
			"path = '/var/cache/apt/pkgcache.bin'"),
		Why: "how fresh the package lists are, so pending-update results can be trusted"},

	// --- Windows software, protections and encryption.
	{Name: "programs", Platforms: []string{windows}, Tables: []string{"programs"},
		SQL: "SELECT name, version, publisher, install_date FROM programs;",
		Why: "installed programs"},
	{Name: "patches", Platforms: []string{windows}, Tables: []string{"patches"},
		SQL: "SELECT hotfix_id, description, installed_on FROM patches;",
		Why: "installed Windows updates"},
	{Name: "windows_update_pause", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, "'PauseUpdatesExpiryTime','PauseQualityUpdatesEndTime'"}),
		Why: "whether Windows Update is paused, which explains a missing security update"},
	{Name: "windows_update_policy", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "'NoAutoUpdate','AUOptions'"}),
		Why: "whether a policy switches automatic updates off; no row means no such policy is set"},
	{Name: "system_root", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "'SystemRoot'"}),
		Why: "which drive Windows runs from, to look up that drive's BitLocker state"},
	{Name: "kernel_guard", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry(
			[2]string{hklm + `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, "'Enabled'"},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Control\CI\Config`, "'VulnerableDriverBlocklistEnable'"},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Control\Lsa`, "'RunAsPPL','LsaCfgFlags'"},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Control\DeviceGuard`, "'EnableVirtualizationBasedSecurity'"},
			[2]string{hklm + `SYSTEM\CurrentControlSet\Control\Terminal Server`, "'fDenyTSConnections'"},
		),
		Why: "memory integrity, the vulnerable-driver blocklist, LSA protection and Remote Desktop settings"},
	{Name: "login_banner", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "'legalnoticecaption','legalnoticetext','LegalNoticeCaption','LegalNoticeText'"}),
		Why: "whether a warning notice is shown before sign-in"},
	{Name: "uac_settings", Platforms: []string{windows}, Tables: []string{"registry"},
		SQL: registry([2]string{hklm + `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "'EnableLUA','ConsentPromptBehaviorAdmin','PromptOnSecureDesktop'"}),
		Why: "whether User Account Control is on and asks before elevating; Security Center's own verdict depends on the session that asks"},
	{Name: "bitlocker", Platforms: []string{windows}, Tables: []string{"bitlocker_info"},
		SQL: "SELECT drive_letter, persistent_volume_id, conversion_status, protection_status, encryption_method, percentage_encrypted, lock_status FROM bitlocker_info;",
		Why: "BitLocker state of each volume, including the encrypted store"},
	{Name: "security_center", Platforms: []string{windows}, Tables: []string{"windows_security_center"},
		SQL: "SELECT firewall, autoupdate, antivirus, antispyware, internet_settings, windows_security_center_service, user_account_control FROM windows_security_center;",
		Why: "firewall, antivirus, automatic updates and UAC health"},
	{Name: "security_products", Platforms: []string{windows}, Tables: []string{"windows_security_products"},
		SQL: "SELECT type, name, state, signatures_up_to_date FROM windows_security_products;",
		Why: "antivirus and firewall products and signature freshness"},
	{Name: "services", Platforms: []string{windows}, Tables: []string{"services"},
		SQL:    "SELECT name, display_name, status, start_type, path, user_account FROM services;",
		Redact: map[string]string{"path": "program-only"},
		Why:    "which services run, including tunnel services, and the program each one runs; its arguments are dropped"},
	{Name: "ssh_server_files", Platforms: []string{windows}, Tables: []string{"file"},
		SQL: fileMeta("path, size, mtime",
			`path = 'C:\ProgramData\ssh\administrators_authorized_keys'`,
			`path = 'C:\ProgramData\ssh\sshd_config'`),
		Why: "whether the OpenSSH server admin key file exists and when it changed; contents are never read"},

	// --- macOS.
	{Name: "apps", Platforms: []string{darwin}, Tables: []string{"apps"},
		SQL: "SELECT name, bundle_short_version, bundle_identifier FROM apps;",
		Why: "installed applications"},
	{Name: "homebrew_packages", Platforms: []string{darwin}, Tables: []string{"homebrew_packages"},
		SQL: "SELECT name, version FROM homebrew_packages;",
		Why: "Homebrew packages"},
	{Name: "disk_encryption", Platforms: []string{darwin}, Tables: []string{"disk_encryption"},
		SQL: "SELECT name, encrypted, type, filevault_status FROM disk_encryption;",
		Why: "FileVault state"},
	{Name: "sip_config", Platforms: []string{darwin}, Tables: []string{"sip_config"},
		SQL: "SELECT config_flag, enabled FROM sip_config;",
		Why: "System Integrity Protection"},
	{Name: "time_machine", Platforms: []string{darwin}, Tables: []string{"time_machine_backups"},
		SQL: "SELECT destination_id, count(*) AS n, max(backup_date) AS last FROM time_machine_backups GROUP BY destination_id;",
		Why: "when Time Machine last finished a backup to each of its disks"},
	{Name: "time_machine_disks", Platforms: []string{darwin}, Tables: []string{"time_machine_destinations"},
		SQL: "SELECT destination_id, consistency_scan_date, bytes_available, bytes_used, encryption FROM time_machine_destinations;",
		Why: "which disks Time Machine backs up to, how full they are and whether they are encrypted; their names are not kept"},
}

// PackFor returns the queries for one platform, sorted by name.
func PackFor(platform string) []Query {
	var out []Query
	for _, q := range Pack {
		for _, p := range q.Platforms {
			if p == platform {
				out = append(out, q)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Allowlist is the exact set of osquery tables the pack uses on a platform.
// It is passed to osquery as --enable_tables, so every other table (curl,
// carves, yara, authenticode, file hashing and the rest) does not exist for
// the duration of the run.
func Allowlist(platform string) []string { return tablesOf(PackFor(platform)) }

func tablesOf(queries []Query) []string {
	seen := map[string]bool{}
	var out []string
	for _, q := range queries {
		for _, t := range q.Tables {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out
}

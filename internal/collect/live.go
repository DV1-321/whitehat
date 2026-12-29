package collect

// LiveWindowMinutes is how far back the live watch reads the event logs on
// every check.
const LiveWindowMinutes = 30

const min30 = "1800000" // LiveWindowMinutes in milliseconds

// livePack holds the queries only the live watch asks: the same event numbers
// as the full pack, over the last 30 minutes instead of 7 or 30 days. Like the
// full pack they are compiled in and read counts and dates, never event text
// (new services excepted, for the program path, and the decoy events, which
// the collector cuts down to a few fixed fields: decoyevents.go).
var livePack = []Query{
	{Name: "live_defender", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("Microsoft-Windows-Windows Defender/Operational", "1006,1015,1116,1117,1118,1119,5001,5010,5012", min30),
		Why: "malware found by Microsoft Defender, or its protection turned off, in the last 30 minutes"},
	{Name: "live_antivirus", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: antivirusEvents(min30),
		Why: "something harmful found by an antivirus that writes its findings to the Windows event log (see events_antivirus) in the last 30 minutes"},
	{Name: "live_security", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("Security", "1102,4625", min30),
		Why: "a cleared Security log and failed sign-ins in the last 30 minutes"},
	{Name: "live_system", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: eventCounts("System", "104", min30),
		Why: "a cleared event log in the last 30 minutes"},
	{Name: "live_services", Platforms: []string{windows}, Tables: []string{"windows_eventlog"},
		SQL: "SELECT data, count(*) AS n, max(datetime) AS last FROM windows_eventlog WHERE channel = 'System' AND eventid = 7045 AND timestamp = '" + min30 + "' GROUP BY data;",
		Why: "services installed in the last 30 minutes and the program each one runs"},
	{Name: "live_decoy_reads", Platforms: []string{windows}, Tables: []string{"windows_eventlog"}, Post: postDecoyReads,
		SQL: decoyReadsSQL(min30),
		Why: "who read a decoy file in the last 30 minutes (see decoy_reads). Not run when no decoy file is recorded"},
	{Name: "live_decoy_signins", Platforms: []string{windows}, Tables: []string{"windows_eventlog"}, Post: postDecoySignIns,
		SQL: decoySignInsSQL(min30),
		Why: "sign-in attempts on the decoy account in the last 30 minutes (see decoy_signins). Not run when no decoy account is recorded"},
}

// liveFromPack names the full-pack queries the live watch also runs, to
// compare the current state with the state when the watch started.
var liveFromPack = map[string]bool{"admins": true, "users": true, "listening_ports": true, "connections": true, "authorized_keys": true, "security_products": true, "startup_items": true, "launch_items": true}

// LivePack is the fixed, small set of read-only queries the live watch runs
// on every check.
func LivePack(platform string) []Query {
	var out []Query
	for _, q := range PackFor(platform) {
		if liveFromPack[q.Name] {
			out = append(out, q)
		}
	}
	for _, q := range livePack {
		for _, p := range q.Platforms {
			if p == platform {
				out = append(out, q)
			}
		}
	}
	return out
}

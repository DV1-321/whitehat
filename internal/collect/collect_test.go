package collect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAllowlistExcludesDangerousTables(t *testing.T) {
	for _, p := range []string{linux, windows, darwin} {
		al := Allowlist(p)
		if len(al) == 0 {
			t.Fatalf("%s: empty allowlist", p)
		}
		for _, bad := range []string{"curl", "curl_certificate", "carves", "yara", "yara_events", "hash", "authenticode", "augeas", "process_memory_map", "shell_history"} {
			for _, a := range al {
				if a == bad {
					t.Errorf("%s: allowlist contains %s", p, bad)
				}
			}
		}
	}
}

func TestPackIsReadOnly(t *testing.T) {
	for _, q := range Pack {
		s := strings.ToUpper(q.SQL)
		for _, verb := range []string{"INSERT", "UPDATE", "DELETE", "ATTACH", "PRAGMA", "CREATE", "DROP", "LOAD_EXTENSION"} {
			if strings.Contains(s, verb+" ") || strings.Contains(s, verb+"(") {
				t.Errorf("%s uses %s", q.Name, verb)
			}
		}
		if !strings.HasPrefix(s, "SELECT ") || !strings.HasSuffix(s, ";") {
			t.Errorf("%s is not a single SELECT statement", q.Name)
		}
		if strings.Contains(q.SQL, "file") && strings.Contains(q.Name, "file") {
			for _, col := range []string{"sha256", "md5", "sha1"} {
				if strings.Contains(q.SQL, col) {
					t.Errorf("%s reads file contents (%s)", q.Name, col)
				}
			}
		}
	}
}

func TestHardenedFlags(t *testing.T) {
	tmp := filepath.Join("tmp", "x")
	f := strings.Join(HardenedFlags("linux", tmp, []string{"os_version", "file"}), " ")
	for _, want := range []string{"--disable_extensions", "--disable_database", "--disable_events", "--disable_distributed", "--disable_carver", "--enable_tables=os_version,file", "--config_path=" + filepath.Join(tmp, "osquery.conf")} {
		if !strings.Contains(f, want) {
			t.Errorf("flags lack %s: %s", want, f)
		}
	}
}

func TestParseAptSimulation(t *testing.T) {
	out := `NOTE: This is only a simulation!
Inst libssl3t64 [3.5.1-1+deb13u1] (3.5.1-1+deb13u2 Debian-Security:13/stable-security [amd64])
Inst proxmox-kernel-6.17.4-3-pve-signed (6.17.4-3 Proxmox:trixie/pve-no-subscription [amd64]) []
Inst vim [2:9.1.1230-2] (2:9.1.1230-3 Debian:13.2/stable, Debian-Security:13/stable-security [amd64])
Conf libssl3t64 (3.5.1-1+deb13u2 Debian-Security:13/stable-security [amd64])
`
	rows := ParseAptSimulation(out)
	if len(rows) != 3 {
		t.Fatalf("rows = %v", rows)
	}
	if rows[0]["package"] != "libssl3t64" || rows[0]["current"] != "3.5.1-1+deb13u1" || rows[0]["candidate"] != "3.5.1-1+deb13u2" || rows[0]["security"] != "true" {
		t.Errorf("row 0 = %v", rows[0])
	}
	if rows[1]["current"] != "" || rows[1]["security"] != "false" || rows[1]["origin"] != "Proxmox:trixie/pve-no-subscription" {
		t.Errorf("row 1 = %v", rows[1])
	}
	if rows[2]["security"] != "true" {
		t.Errorf("row 2 = %v", rows[2])
	}
}

func TestSSHFingerprint(t *testing.T) {
	// ssh-keygen -lf prints SHA256:<base64 without padding> of the decoded key blob.
	got := sshFingerprint("AAAAC3NzaC1lZDI1NTE5AAAAIGb4n6tmG2v0dxXz1fW1bQ0r5o3vX7bZ5hQyq3Gm3pQk")
	if !strings.HasPrefix(got, "SHA256:") || len(got) != 7+43 {
		t.Fatalf("fingerprint = %q", got)
	}
	if sshFingerprint("!!!") != "unparseable-key" {
		t.Fatal("bad key not flagged")
	}
}

func TestParseRows(t *testing.T) {
	rows, err := parseRows([]byte(`[{"a":"1","b":null,"c":2}]`))
	if err != nil || rows[0]["a"] != "1" || rows[0]["b"] != "" || rows[0]["c"] != "2" {
		t.Fatalf("rows = %v err = %v", rows, err)
	}
	if _, err := parseRows([]byte("Error: no such table: curl")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUnsafeBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission test")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "osqueryd")
	os.WriteFile(bin, []byte("x"), 0o755)
	os.Chmod(dir, 0o755)
	if p := unsafeBinary(bin, "linux"); p != "" && os.Geteuid() == 0 {
		// t.TempDir lives under a sticky, world-writable /tmp; that alone is allowed.
		t.Fatalf("safe binary flagged: %s", p)
	}
	os.Chmod(bin, 0o777)
	if p := unsafeBinary(bin, "linux"); !strings.Contains(p, "writable") {
		t.Fatalf("world-writable binary not flagged: %q", p)
	}
	os.Chmod(bin, 0o755)
	os.Chmod(dir, 0o777)
	if p := unsafeBinary(bin, "linux"); !strings.Contains(p, "writable") {
		t.Fatalf("world-writable directory not flagged: %q", p)
	}
}

func TestCompareDotted(t *testing.T) {
	if compareDotted("5.23.1", "5.24.1") >= 0 || compareDotted("5.24.1", "5.24.1") != 0 || compareDotted("5.100.0", "5.24.1") <= 0 {
		t.Fatal("compareDotted is wrong")
	}
}

// TestRealOsquery runs the full pack against a real osquery when
// WHITEHAT_OSQUERY points at one (for example /opt/whitehat/osqueryd).
func TestRealOsquery(t *testing.T) {
	path := os.Getenv("WHITEHAT_OSQUERY")
	if path == "" {
		t.Skip("set WHITEHAT_OSQUERY to run against a real osquery")
	}
	s, err := Run(context.Background(), Options{OsqueryPath: path, Host: "itest", Timeout: time.Minute, AptSimulation: false, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tb := range s.Tables {
		if tb.Error != "" && !strings.HasPrefix(name, "docker_") {
			t.Errorf("%s failed: %s", name, tb.Error)
		}
	}
	flags := map[string]string{}
	for _, r := range s.Tables["osquery_flags"].Rows {
		flags[r["name"]] = r["value"]
	}
	if flags["disable_extensions"] != "true" || flags["enable_tables"] == "" || !strings.Contains(flags["config_path"], "whitehat-osq-") {
		t.Fatalf("hardening not in force: %v", flags)
	}
	if s.First("osquery_info")["extensions"] != "inactive" {
		t.Fatalf("extensions = %q", s.First("osquery_info")["extensions"])
	}
}

// The apt simulation must stay a simulation that writes nothing: -s, no lock,
// and the package cache kept in memory.
func TestAptCommandIsReadOnly(t *testing.T) {
	c := strings.Join(AptCommand, " ")
	for _, want := range []string{"/usr/bin/apt-get -s ", "Debug::NoLocking=true", "Dir::Cache::pkgcache= ", "Dir::Cache::srcpkgcache= ", " dist-upgrade"} {
		if !strings.Contains(c+" ", want) {
			t.Errorf("apt command lacks %q: %s", want, c)
		}
	}
	for _, bad := range []string{" -y", "--yes", " install", " update "} {
		if strings.Contains(c+" ", bad) {
			t.Errorf("apt command contains %q", bad)
		}
	}
}

func TestRunsElevatedCheckExists(t *testing.T) {
	// The value depends on who runs the tests; this only pins that root is
	// recognised on Unix.
	if runtime.GOOS != "windows" && os.Geteuid() == 0 && !isElevated() {
		t.Error("root not recognised as elevated")
	}
}

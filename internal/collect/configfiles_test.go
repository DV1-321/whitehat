package collect

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

// tree writes files under a folder that stands for "/" in a test.
func tree(t *testing.T, files map[string]string) *configReader {
	t.Helper()
	root := t.TempDir()
	for p, body := range files {
		name := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &configReader{root: root}
}

// short writes the rows of a table as "keyword=value@match file" lines.
func short(tb snapshot.Table) []string {
	var out []string
	for _, r := range tb.Rows {
		line := r["keyword"] + "=" + r["value"]
		if r["match"] != "" {
			line += "@" + r["match"]
		}
		out = append(out, line+" "+path.Base(r["file"]))
	}
	return out
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// The gate lets through the four fixed places and nothing else.
func TestConfigGate(t *testing.T) {
	for _, p := range []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/ssh/sshd_config.d/50-cloud-init.conf", "/etc/default/ufw", "/etc/apt/apt.conf.d", "/etc/apt/apt.conf.d/20auto-upgrades", "/sys/block/dm-0/dm/uuid", "/sys/block/dm-12345/dm/uuid"} {
		if !configAllowed(p) {
			t.Errorf("%s is refused", p)
		}
	}
	for _, p := range []string{"", "/", "/etc/shadow", "/etc/ssh", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/sshd_config.d/x", "/etc/ssh/sshd_config.d/../ssh_host_rsa_key",
		"/etc/ssh/sshd_config.d/sub/x.conf", "/etc/ssh/sshd_config.d/.hidden.conf", "/etc/ssh/sshd_config.d/..conf/../../shadow", "/etc/apt/apt.conf.d/../../shadow",
		"/etc/apt/apt.conf.d/sub/x", "/etc/apt/apt.conf", "/etc/apt/auth.conf", "/etc/apt/apt.conf.d/", "/etc/default/ufw/x", "/etc/default/grub", "/etc/ssh/sshd_config/x",
		`/etc/apt/apt.conf.d/a\b`, "etc/ssh/sshd_config", "/root/.ssh/id_ed25519",
		"/sys/block/dm-/dm/uuid", "/sys/block/dm-123456/dm/uuid", "/sys/block/dm-1/dm/name", "/sys/block/dm-1/dm", "/sys/block/sda/dm/uuid", "/sys/block/dm-1a/dm/uuid", "/sys/block/dm-1/../sda/dm/uuid", "/sys/block/dm--1/dm/uuid", "/sys/block/dm-1/dm/uuid/"} {
		if configAllowed(p) {
			t.Errorf("%s is let through", p)
		}
	}
}

// Whatever the files say, the reader looks at the fixed places only: an
// Include of another file is noted and not followed, and no text of a file
// reaches the tables. The fixed places are written out here a second time, so
// that widening the list in the code alone fails this test.
func TestConfigReadsOnlyFixedPaths(t *testing.T) {
	const canary = "CANARY-7f3a"
	c := tree(t, map[string]string{
		"/etc/ssh/sshd_config": "Include /etc/shadow\nInclude /etc/ssh/extra.conf ../secret\nInclude /etc/ssh/sshd_config.d/*.conf\n" +
			"Banner " + canary + "\nPasswordAuthentication " + canary + "\nMatch User " + canary + "\n PermitRootLogin yes\n",
		"/etc/ssh/sshd_config.d/10-a.conf":  "Include /etc/ssh/sshd_config.d/*.conf\nInclude /etc/secret\nPermitRootLogin no # " + canary + "\n",
		"/etc/ssh/sshd_config.d/notes.txt":  canary,
		"/etc/ssh/sshd_config.d/.dot.conf":  "PasswordAuthentication yes\n",
		"/etc/ssh/extra.conf":               "PasswordAuthentication yes\n",
		"/etc/shadow":                       canary,
		"/etc/secret":                       canary,
		"/etc/default/ufw":                  "DEFAULT_INPUT_POLICY=\"" + canary + "\"\nIPV6=yes\n",
		"/etc/apt/apt.conf.d/20auto":        "APT::Periodic::Unattended-Upgrade \"" + canary + "\";\n#include \"/etc/secret\"\n",
		"/etc/apt/apt.conf.d/99proxy":       "Acquire::http::Proxy \"http://user:" + canary + "@proxy.invalid/\";\n",
		"/etc/apt/apt.conf.d/sub/inner":     canary,
		"/etc/apt/apt.conf":                 "APT::Periodic::Unattended-Upgrade \"1\";\n",
		"/etc/apt/auth.conf":                canary,
		"/etc/ssh/ssh_host_ed25519_key":     canary,
		"/etc/ssh/sshd_config.d/sub/x.conf": canary,
	})
	tables := configTables(c)
	// A device name is used for its number only: no other name reaches the disk.
	tables["root_volume"] = rootVolumeTable(c, []string{"/dev/mapper/" + canary, "/dev/dm-1/../../etc/shadow", "/dev/sda1", "", "/dev/dm-7"})
	fixed := []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/ssh/sshd_config.d/*.conf", "/etc/default/ufw", "/etc/apt/apt.conf.d", "/etc/apt/apt.conf.d/*", "/sys/block/dm-7/dm/uuid"}
	if len(c.seen) < 6 {
		t.Fatalf("the reader looked at too little to prove anything: %v", c.seen)
	}
	for _, p := range c.seen {
		ok := path.Clean(p) == p
		if ok {
			ok = false
			for _, f := range fixed {
				if m, _ := path.Match(f, p); m {
					ok = true
				}
			}
		}
		if !ok {
			t.Errorf("the reader looked at %s, which is outside the fixed list", p)
		}
	}
	b, _ := json.Marshal(tables)
	if strings.Contains(string(b), canary) {
		t.Errorf("text of a file reached the snapshot: %s", b)
	}
	same(t, "sshd_config", short(tables["sshd_config"]), []string{
		"include=elsewhere sshd_config", "include=elsewhere sshd_config", "include=elsewhere sshd_config", "include=dropins sshd_config",
		"include=elsewhere 10-a.conf", "include=elsewhere 10-a.conf", "permitrootlogin=no 10-a.conf",
		"passwordauthentication=other sshd_config", "permitrootlogin=yes@some sshd_config"})
	same(t, "ufw_defaults", short(tables["ufw_defaults"]), []string{"default_input_policy=other ufw"})
	same(t, "apt_periodic", short(tables["apt_periodic"]), []string{"apt::periodic::unattended-upgrade=other 20auto", "directive=include 20auto"})
	for name, tb := range tables {
		if tb.Source != configSource || tb.Query == "" || tb.Error != "" {
			t.Errorf("%s: source %q, query %q, error %q", name, tb.Source, tb.Query, tb.Error)
		}
	}
}

// The code of this step names no path but the fixed ones, and opens files in
// one place only: the reader, behind the gate.
func TestConfigCodeNamesOnlyFixedPaths(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "configfiles.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fixed := map[string]bool{"/etc/ssh/sshd_config": true, "/etc/ssh/sshd_config.d": true, "/etc/default/ufw": true, "/etc/apt/apt.conf.d": true, "/etc/ssh/": true,
		"/sys/block/dm-": true, "/dm/uuid": true, "/dev/dm-": true}
	pathLike := regexp.MustCompile(`^/[A-Za-z]`)
	opens := map[string]bool{"Open": true, "OpenFile": true, "ReadFile": true, "ReadDir": true, "Lstat": true, "Stat": true, "Readlink": true, "Glob": true, "Walk": true, "WalkDir": true, "EvalSymlinks": true, "DirFS": true}
	for _, decl := range f.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		reader := false
		if isFunc && fn.Recv != nil && len(fn.Recv.List) == 1 {
			if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
				if id, ok := star.X.(*ast.Ident); ok && id.Name == "configReader" {
					reader = true
				}
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					break
				}
				if v, err := strconv.Unquote(x.Value); err == nil && pathLike.MatchString(v) && !fixed[v] {
					t.Errorf("%s names the path %q, which is not one of the fixed ones", fset.Position(x.Pos()), v)
				}
			case *ast.SelectorExpr:
				if pkg, ok := x.X.(*ast.Ident); ok && (pkg.Name == "os" || pkg.Name == "filepath" || pkg.Name == "ioutil" || pkg.Name == "exec") && (opens[x.Sel.Name] || pkg.Name == "exec") && !reader {
					t.Errorf("%s: %s.%s is used outside the reader, so not behind the gate", fset.Position(x.Pos()), pkg.Name, x.Sel.Name)
				}
			}
			return true
		})
	}
	// Inside the reader every path goes through the gate first.
	src, _ := os.ReadFile("configfiles.go")
	if n := strings.Count(string(src), "c.real(p)"); n != 2 {
		t.Errorf("the reader has 2 methods that touch the disk and each asks the gate once; found %d", n)
	}
	want := map[string]bool{"/etc/ssh/sshd_config": true, "/etc/ssh/sshd_config.d/*.conf": true, "/etc/default/ufw": true, "/etc/apt/apt.conf.d/*": true, "/sys/block/dm-*/dm/uuid": true}
	if len(ConfigPaths) != len(want) {
		t.Errorf("ConfigPaths = %v", ConfigPaths)
	}
	for _, p := range ConfigPaths {
		if !want[p] {
			t.Errorf("ConfigPaths holds %s", p)
		}
	}
}

// A link, a folder, a file that is too big and a folder with too many files
// are refused, each with its word.
func TestConfigRefusals(t *testing.T) {
	c := tree(t, map[string]string{
		"/etc/ssh/sshd_config":               "Include sshd_config.d/*.conf\nPasswordAuthentication no\n",
		"/etc/ssh/sshd_config.d/10-big.conf": strings.Repeat("# filler\n", configBytes/9+10) + "PasswordAuthentication yes\n",
		"/etc/ssh/sshd_config.d/20-ok.conf":  "PasswordAuthentication yes\n",
		"/etc/shadow":                        "secret",
	})
	link := filepath.Join(c.root, "etc", "ssh", "sshd_config.d", "30-link.conf")
	linked := os.Symlink(filepath.Join(c.root, "etc", "shadow"), link) == nil
	want := []string{"include=dropins sshd_config", "problem=too-big 10-big.conf", "passwordauthentication=yes 20-ok.conf"}
	if linked {
		want = append(want, "problem=not-regular 30-link.conf")
	}
	same(t, "sshd_config", short(sshdTable(c)), append(want, "passwordauthentication=no sshd_config"))

	// No main file, a folder where a file should be, and too many files.
	c = tree(t, map[string]string{"/etc/default/ufw/x": "DEFAULT_INPUT_POLICY=DROP\n"})
	same(t, "no sshd_config", short(sshdTable(c)), []string{"problem=missing sshd_config"})
	same(t, "ufw is a folder", short(ufwTable(c)), []string{"problem=not-regular ufw"})
	same(t, "no apt.conf.d", short(aptTable(c)), []string{"problem=missing apt.conf.d"})
	many := map[string]string{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"}
	for i := 0; i <= configFiles; i++ {
		many["/etc/ssh/sshd_config.d/"+strconv.Itoa(1000+i)+".conf"] = "PermitRootLogin no\n"
		many["/etc/apt/apt.conf.d/"+strconv.Itoa(1000+i)] = "\n"
	}
	c = tree(t, many)
	same(t, "too many drop-ins", short(sshdTable(c)), []string{"include=dropins sshd_config", "problem=too-many sshd_config.d"})
	same(t, "too many apt files", short(aptTable(c)), []string{"problem=too-many apt.conf.d"})
}

// sshd uses the first value it meets, and the drop-in files stand where the
// Include line is: the rows come in that order.
func TestSshdOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"Include at the top: drop-ins in name order, then the main file": {
			map[string]string{
				"/etc/ssh/sshd_config":                       "# a comment\nInclude /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin prohibit-password\n",
				"/etc/ssh/sshd_config.d/60-later.conf":       "PasswordAuthentication no\n",
				"/etc/ssh/sshd_config.d/50-cloud-init.conf":  "PasswordAuthentication yes\n",
				"/etc/ssh/sshd_config.d/50-cloud-init.conf~": "PermitRootLogin yes\n",
			},
			[]string{"include=dropins sshd_config", "passwordauthentication=yes 50-cloud-init.conf", "passwordauthentication=no 60-later.conf", "passwordauthentication=no sshd_config", "permitrootlogin=prohibit-password sshd_config"},
		},
		"Include after the keyword: the main file's value comes first": {
			map[string]string{
				"/etc/ssh/sshd_config":                 "PasswordAuthentication no\nInclude sshd_config.d/*.conf\nPermitRootLogin no\n",
				"/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\nPermitRootLogin yes\n",
			},
			[]string{"passwordauthentication=no sshd_config", "include=dropins sshd_config", "passwordauthentication=yes 50-cloud.conf", "permitrootlogin=yes 50-cloud.conf", "permitrootlogin=no sshd_config"},
		},
		"no Include: the drop-ins are not read": {
			map[string]string{"/etc/ssh/sshd_config": "PermitEmptyPasswords no\n", "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\n"},
			[]string{"permitemptypasswords=no sshd_config"},
		},
		"mixed case, an equals sign, quotes, a comment after the value": {
			map[string]string{"/etc/ssh/sshd_config": "  passwordAUTHENTICATION   NO\nPermitRootLogin=\"Prohibit-Password\"\nPERMITEMPTYPASSWORDS = no # really\r\nPermitUserEnvironment LANG,LC_*\nPasswordAuthentication yes no\nPermitRootLogin\n"},
			[]string{"passwordauthentication=no sshd_config", "permitrootlogin=prohibit-password sshd_config", "permitemptypasswords=no sshd_config", "permituserenvironment=other sshd_config", "passwordauthentication=other sshd_config", "permitrootlogin=other sshd_config"},
		},
		"Match blocks: some, all, and one that ends with its file": {
			map[string]string{
				"/etc/ssh/sshd_config":             "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nMatch Address 192.0.2.0/24\n PasswordAuthentication yes\nMatch ALL\nPermitRootLogin no\nInclude /etc/ssh/sshd_config.d/*.conf\n",
				"/etc/ssh/sshd_config.d/10-m.conf": "PermitRootLogin no\nMatch User backup\nPermitRootLogin yes\n",
			},
			[]string{"include=dropins sshd_config", "permitrootlogin=no 10-m.conf", "permitrootlogin=yes@some 10-m.conf", "passwordauthentication=no sshd_config", "passwordauthentication=yes@some sshd_config",
				"permitrootlogin=no@all sshd_config", "include=dropins@all sshd_config", "permitrootlogin=no@all 10-m.conf", "permitrootlogin=yes@some 10-m.conf"},
		},
		"how a password gets in besides PasswordAuthentication": {
			map[string]string{"/etc/ssh/sshd_config": "UsePAM yes\nChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM maybe\n" +
				"AuthenticationMethods publickey,password publickey,keyboard-interactive:pam\nAuthenticationMethods any\nauthenticationmethods \"PublicKey,Hostbased\" gssapi-with-mic\n" +
				"AuthenticationMethods publickey,secret-word keyboard-interactive:CANARY\nAuthenticationMethods\nAuthenticationMethods " + strings.Repeat("publickey ", sshdLists+1) + "\n" +
				"Match User deploy\nAuthenticationMethods password\nKbdInteractiveAuthentication yes\n"},
			[]string{"usepam=yes sshd_config", "kbdinteractiveauthentication=no sshd_config", "kbdinteractiveauthentication=yes sshd_config", "usepam=other sshd_config",
				"authenticationmethods=publickey,password publickey,keyboard-interactive sshd_config", "authenticationmethods=any sshd_config", "authenticationmethods=publickey,hostbased gssapi-with-mic sshd_config",
				"authenticationmethods=publickey,other keyboard-interactive sshd_config", "authenticationmethods=other sshd_config", "authenticationmethods=other sshd_config",
				"authenticationmethods=password@some sshd_config", "kbdinteractiveauthentication=yes@some sshd_config"},
		},
		"a file that starts with a byte order mark is not read": {
			map[string]string{
				"/etc/ssh/sshd_config":               "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n",
				"/etc/ssh/sshd_config.d/10-bom.conf": "\xef\xbb\xbfPasswordAuthentication yes\nPermitRootLogin yes\n",
				"/etc/ssh/sshd_config.d/20-ok.conf":  "PermitRootLogin no\n",
			},
			[]string{"include=dropins sshd_config", "problem=byte-order-mark 10-bom.conf", "permitrootlogin=no 20-ok.conf", "passwordauthentication=no sshd_config"},
		},
		"a main file that starts with a byte order mark": {
			map[string]string{"/etc/ssh/sshd_config": "\xef\xbb\xbf# comment\nPasswordAuthentication no\n"},
			[]string{"problem=byte-order-mark sshd_config"},
		},
	} {
		tb := sshdTable(tree(t, tc.files))
		same(t, name, short(tb), tc.want)
		if b, _ := json.Marshal(tb); strings.Contains(string(b), "CANARY") || strings.Contains(string(b), "secret-word") {
			t.Errorf("%s: text of a file reached the table: %s", name, b)
		}
	}
	// The assessment tells today's collector from an older one by this word.
	if !strings.Contains(sshdQuery, "UsePAM") {
		t.Error("the question of sshd_config no longer names UsePAM")
	}
}

func TestUfwAndApt(t *testing.T) {
	for body, want := range map[string]string{
		"# DEFAULT_INPUT_POLICY=\"ACCEPT\"\nDEFAULT_INPUT_POLICY=\"DROP\"\n":    "drop",
		"DEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_INPUT_POLICY='accept' # open\n": "accept",
		"DEFAULT_INPUT_POLICY=REJECT\r\n":                                       "reject",
		"DEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n":                                    "unset",
		"DEFAULT_INPUT_POLICY=\"$(cat /etc/shadow)\"\n":                         "other",
	} {
		same(t, body, short(ufwTable(tree(t, map[string]string{"/etc/default/ufw": body}))), []string{"default_input_policy=" + want + " ufw"})
	}
	c := tree(t, map[string]string{
		"/etc/apt/apt.conf.d/10periodic":           "// APT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Update-Package-Lists \"1\";\napt::periodic::unattended-upgrade \"0\";\n",
		"/etc/apt/apt.conf.d/20auto-upgrades":      "APT::Periodic {\n  Update-Package-Lists \"1\"; /* APT::Periodic::Unattended-Upgrade \"7\"; */\n  Unattended-Upgrade \"1\";\n};\n",
		"/etc/apt/apt.conf.d/50unattended":         "Unattended-Upgrade::Allowed-Origins {\n \"${distro_id}:${distro_codename}-security\";\n};\nAcquire::http::Proxy \"http://proxy.invalid:3128//APT::Periodic::Unattended-Upgrade\";\n",
		"/etc/apt/apt.conf.d/60nested.conf":        "APT { Periodic { Unattended-Upgrade \"always\"; }; };\n",
		"/etc/apt/apt.conf.d/70old.dpkg-old":       "APT::Periodic::Unattended-Upgrade \"0\";\n",
		"/etc/apt/apt.conf.d/80 spaced":            "APT::Periodic::Unattended-Upgrade \"0\";\n",
		"/etc/apt/apt.conf.d/90clear":              "#clear APT::Periodic;\n# a comment\n",
		"/etc/apt/apt.conf.d/95odd":                "APT::Periodic::Unattended-Upgrade \"-1\";\nAPT::Periodic::Unattended-Upgrade \"12345\";\n",
		"/etc/apt/apt.conf.d/99zz/inside-a-folder": "APT::Periodic::Unattended-Upgrade \"0\";\n",
	})
	same(t, "apt_periodic", short(aptTable(c)), []string{
		aptUnattended + "=0 10periodic", aptUnattended + "=1 20auto-upgrades", aptUnattended + "=always 60nested.conf", "directive=clear 90clear",
		aptUnattended + "=other 95odd", aptUnattended + "=other 95odd"})
}

// The two tables added for the system disk are asked for on Linux only, with
// fixed questions, and the tables that read any file or setting by name stay
// off every platform's list.
func TestHardeningQueriesAreFixed(t *testing.T) {
	want := map[string]string{
		"root_mount":            "SELECT device, device_alias, path, type FROM mounts WHERE path = '/';",
		"block_devices":         "SELECT name, parent, type, uuid FROM block_devices WHERE name NOT LIKE '/dev/loop%' AND name NOT LIKE '/dev/ram%';",
		"update_timers":         "SELECT id, active_state, sub_state, unit_file_state FROM systemd_units WHERE id IN ('apt-daily.timer','apt-daily-upgrade.timer','dnf-automatic.timer','dnf-automatic-install.timer','dnf5-automatic.timer');",
		"update_log":            "SELECT path, mtime FROM file WHERE path = '/var/log/unattended-upgrades/unattended-upgrades.log';",
		"windows_update_policy": `SELECT key, name, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' AND name IN ('NoAutoUpdate','AUOptions');`,
		"system_root":           `SELECT key, name, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion' AND name IN ('SystemRoot');`,
	}
	for _, q := range Pack {
		for _, tb := range q.Tables {
			if tb == "mounts" || tb == "block_devices" {
				if len(q.Platforms) != 1 || q.Platforms[0] != linux || len(q.Tables) != 1 || want[q.Name] == "" {
					t.Errorf("%s uses %s on %v", q.Name, tb, q.Platforms)
				}
			}
		}
		if sql, ok := want[q.Name]; ok {
			if q.SQL != sql {
				t.Errorf("%s asks %q", q.Name, q.SQL)
			}
			delete(want, q.Name)
		}
	}
	for name := range want {
		t.Errorf("the pack has no query %s", name)
	}
	for _, p := range []string{linux, windows, darwin} {
		for _, a := range Allowlist(p) {
			if a == "augeas" || a == "plist" || (p != linux && (a == "mounts" || a == "block_devices")) {
				t.Errorf("%s: the allowlist contains %s", p, a)
			}
		}
	}
}

// Of the kernel's line about the root volume one word is kept.
func TestRootVolume(t *testing.T) {
	const canary = "CANARY-9c1e"
	c := tree(t, map[string]string{
		"/sys/block/dm-0/dm/uuid": "CRYPT-LUKS2-" + canary + "-dm_crypt-0\n",
		"/sys/block/dm-1/dm/uuid": "LVM-" + canary + "\n",
		"/sys/block/dm-2/dm/uuid": "\n",
		"/sys/block/dm-3/dm/name": "x",
	})
	for name, tc := range map[string]struct {
		devices []string
		want    string
	}{
		"a logical volume":                {[]string{"/dev/dm-1", "/dev/mapper/vg-root"}, "/dev/dm-1=lvm"},
		"an encrypted volume":             {[]string{"/dev/dm-0", "/dev/mapper/cryptroot"}, "/dev/dm-0=other"},
		"a volume with no id":             {[]string{"/dev/dm-2"}, "/dev/dm-2=other"},
		"no such volume":                  {[]string{"/dev/dm-3"}, "/dev/dm-3=missing"},
		"a partition":                     {[]string{"/dev/sda2", "/dev/sda2"}, ""},
		"a mapper name with no number":    {[]string{"", "/dev/mapper/vg-root"}, ""},
		"a name that is not a number":     {[]string{"/dev/dm-1/../dm-0", "/dev/dm-x"}, ""},
		"the first name that is a volume": {[]string{"/dev/mapper/root", "/dev/dm-1", "/dev/dm-0"}, "/dev/dm-1=lvm"},
	} {
		tb := rootVolumeTable(c, tc.devices)
		got := ""
		for _, r := range tb.Rows {
			got += r["device"] + "=" + r["kind"]
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		if b, _ := json.Marshal(tb); strings.Contains(string(b), canary) || tb.Source != configSource || tb.Rows == nil {
			t.Errorf("%s: %s", name, b)
		}
	}
}

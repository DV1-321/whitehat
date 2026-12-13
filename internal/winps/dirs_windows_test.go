package winps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Windows' own folders come from Windows, whatever the environment says: an
// account's own environment can name folders of its own, and a process
// started with administrator rights for that account inherits it.
func TestFoldersFromWindows(t *testing.T) {
	fake := t.TempDir()
	for _, k := range []string{"SystemRoot", "windir", "ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "ComSpec", "ProgramData", "ALLUSERSPROFILE"} {
		t.Setenv(k, fake)
	}
	t.Setenv("SystemDrive", "Q:")
	pd := ProgramData()
	if st, err := os.Stat(pd); err != nil || !st.IsDir() || strings.HasPrefix(pd, fake) || !strings.EqualFold(filepath.VolumeName(pd), filepath.VolumeName(Root())) {
		t.Errorf("ProgramData: %q %v", pd, err)
	}
	if _, err := os.Stat(PowerShell()); err != nil || strings.HasPrefix(PowerShell(), fake) {
		t.Errorf("PowerShell: %s %v", PowerShell(), err)
	}
	if !strings.EqualFold(filepath.Base(System32()), "System32") || !strings.EqualFold(filepath.Dir(System32()), Root()) {
		t.Errorf("System32 %q, Root %q", System32(), Root())
	}
	pf := ProgramFiles()
	if st, err := os.Stat(pf); err != nil || !st.IsDir() || strings.HasPrefix(pf, fake) || !filepath.IsAbs(pf) {
		t.Errorf("Program Files: %q %v", pf, err)
	}
	if f := ProgramFolders(); len(f) == 0 || f[0] != pf {
		t.Errorf("Program Files folders: %q", f)
	}
	t.Setenv("PUBLIC", fake)
	if p := Public(); p == "" || strings.HasPrefix(p, fake) || !filepath.IsAbs(p) {
		t.Errorf("Public: %q", p)
	}

	env := Env([]string{"SystemRoot=" + fake, "WINDIR=" + fake, "ProgramW6432=" + fake, "PSModulePath=" + fake, "KEEP=me", "comspec=" + fake})
	seen := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if _, twice := seen[strings.ToUpper(k)]; twice {
			t.Errorf("%s twice", k)
		}
		seen[strings.ToUpper(k)] = v
		if strings.HasPrefix(v, fake) {
			t.Errorf("%s still names the environment's folder", kv)
		}
	}
	if seen["SYSTEMROOT"] != Root() || seen["WINDIR"] != Root() || seen["PROGRAMW6432"] != pf || seen["KEEP"] != "me" || seen["COMSPEC"] != filepath.Join(System32(), "cmd.exe") ||
		seen["PROGRAMDATA"] != pd || seen["ALLUSERSPROFILE"] != pd || seen["SYSTEMDRIVE"] != filepath.VolumeName(Root()) {
		t.Errorf("environment: %q", env)
	}
	if _, ok := seen["PSMODULEPATH"]; ok {
		t.Error("PSModulePath was kept")
	}
}

// Nothing reaches a program whitehat starts that has .NET load a library of
// the account's choosing into it, whatever the case of the name.
func TestEnvWithoutDotNetLoaders(t *testing.T) {
	loaders := []string{"COR_ENABLE_PROFILING=1", "COR_PROFILER={00000000-0000-0000-0000-000000000001}", `COR_PROFILER_PATH=C:\Users\u\p.dll`,
		`cor_profiler_path_64=C:\Users\u\p.dll`, "CORECLR_ENABLE_PROFILING=1", `CORECLR_PROFILER_PATH=C:\Users\u\p.dll`, `COMPlus_InstallRoot=C:\Users\u\fw`,
		"complus_ETWEnabled=0", `DOTNET_STARTUP_HOOKS=C:\Users\u\h.dll`, "APPDOMAIN_MANAGER_ASM=evil, Version=1.0.0.0", "APPDOMAIN_MANAGER_TYPE=Evil.Manager"}
	env := Env(append(loaders, "KEEP=me", "CORPORATE=yes", "DOTNETISH=1"))
	kept := map[string]bool{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		kept[strings.ToUpper(k)] = true
	}
	for _, kv := range loaders {
		if k, _, _ := strings.Cut(kv, "="); kept[strings.ToUpper(k)] {
			t.Errorf("%s reaches the program", k)
		}
	}
	// Names that only look alike stay.
	for _, k := range []string{"KEEP", "CORPORATE", "DOTNETISH"} {
		if !kept[k] {
			t.Errorf("%s was dropped", k)
		}
	}
}

// Only a leading %SystemDrive% is filled in; any other variable, or a path
// that is not whole, is refused.
func TestWithDrive(t *testing.T) {
	for in, want := range map[string]string{
		`%SystemDrive%\ProgramData`: `C:\ProgramData`,
		`%SYSTEMDRIVE%\ProgramData`: `C:\ProgramData`,
		`D:\Data\ProgramData`:       `D:\Data\ProgramData`,
		`%USERPROFILE%\ProgramData`: "",
		`%SystemDrive%\%x%`:         "",
		`ProgramData`:               "",
		`\ProgramData`:              "",
		"":                          "",
	} {
		if got := withDrive(in, "C:"); got != want {
			t.Errorf("withDrive(%q) = %q, want %q", in, got, want)
		}
	}
	if got := withDrive(`%SystemDrive%\ProgramData`, ""); got != "" {
		t.Errorf("without a drive: %q", got)
	}
}

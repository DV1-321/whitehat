//go:build windows

package winps

import (
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// Windows' own folders, as Windows says them, never as the environment does.
//
// An account's own environment (HKCU\Environment) may set SystemRoot,
// windir, SystemDrive, ComSpec, ProgramFiles, ProgramW6432 and ProgramData to
// folders of its own, and a process that Task Scheduler or "Run as
// administrator" starts for that account with administrator rights inherits
// them. A program found through them (powershell.exe, auditpol.exe,
// whitehat.exe under Program Files), or a log read back from ProgramData,
// could then be one that any program running as the account put there. So
// the system folder comes from GetSystemDirectoryW, and Program Files and
// ProgramData from the machine's registry (HKLM), which only administrators
// can change.

var (
	once     sync.Once
	system32 string
	pf64     string   // Program Files of 64-bit programs
	folders  []string // both Program Files folders, the 64-bit one first
	pdata    string   // ProgramData
	public   string   // the Public folder, whose Desktop every account sees
)

func look() {
	once.Do(func() {
		buf := make([]uint16, 300)
		n, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && int(n) < len(buf) {
			system32 = filepath.Clean(syscall.UTF16ToString(buf[:n]))
		} else {
			system32 = `C:\Windows\System32`
		}
		const cv = `SOFTWARE\Microsoft\Windows\CurrentVersion`
		pf64 = regString(cv, "ProgramW6432Dir")
		if pf64 == "" {
			pf64 = regString(cv, "ProgramFilesDir") // 32-bit Windows
		}
		for _, d := range []string{pf64, regString(cv, "ProgramFilesDir (x86)")} {
			if d != "" && (len(folders) == 0 || !strings.EqualFold(folders[0], d)) {
				folders = append(folders, d)
			}
		}
		// Windows keeps it as "%SystemDrive%\ProgramData". Windows' own
		// lookup fills in SystemDrive from the environment, so whitehat
		// fills in the drive of the Windows folder itself.
		const profiles = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
		pdata = withDrive(regRaw(profiles, "ProgramData", syscall.REG_EXPAND_SZ), filepath.VolumeName(system32))
		public = withDrive(regRaw(profiles, "Public", syscall.REG_EXPAND_SZ), filepath.VolumeName(system32))
	})
}

// withDrive puts drive in place of a leading %SystemDrive%. What is left must
// be an absolute path that names no other environment variable, or it is "".
func withDrive(s, drive string) string {
	const sd = "%systemdrive%"
	if len(s) >= len(sd) && strings.EqualFold(s[:len(sd)], sd) {
		s = drive + s[len(sd):]
	}
	if strings.Contains(s, "%") || !filepath.IsAbs(s) {
		return ""
	}
	return filepath.Clean(s)
}

// regString reads a plain text value under HKEY_LOCAL_MACHINE, in the
// registry of 64-bit programs. A value that is not an absolute path, or that
// names an environment variable, is "".
func regString(path, name string) string { return withDrive(regRaw(path, name, syscall.REG_SZ), "") }

// regRaw reads a text value under HKEY_LOCAL_MACHINE, in the registry of
// 64-bit programs, as it is stored: "" unless it is plain text or, when
// expand says so, text that names environment variables (never expanded).
func regRaw(path, name string, expand uint32) string {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var k syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &k) != nil {
		return ""
	}
	defer syscall.RegCloseKey(k)
	nm, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var typ uint32
	buf := make([]byte, 1024)
	size := uint32(len(buf))
	if syscall.RegQueryValueEx(k, nm, nil, &typ, &buf[0], &size) != nil || (typ != syscall.REG_SZ && typ != expand) || size < 2 || int(size) > len(buf) {
		return ""
	}
	u := make([]uint16, size/2)
	for i := range u {
		u[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}

// System32 is Windows' own program folder, such as C:\Windows\System32.
func System32() string { look(); return system32 }

// Root is the Windows folder, such as C:\Windows.
func Root() string { return filepath.Dir(System32()) }

// PowerShell is Windows PowerShell's program.
func PowerShell() string {
	return filepath.Join(System32(), "WindowsPowerShell", "v1.0", "powershell.exe")
}

// ProgramFiles is the Program Files folder of 64-bit programs, such as
// C:\Program Files; "" when the registry does not say.
func ProgramFiles() string { look(); return pf64 }

// ProgramFolders are the Program Files folders, the 64-bit one first.
func ProgramFolders() []string { look(); return append([]string(nil), folders...) }

// ProgramData is the folder for every account's program data, such as
// C:\ProgramData; "" when the registry does not say.
func ProgramData() string { look(); return pdata }

// Public is the folder every account shares, such as C:\Users\Public; its
// Desktop shows on every account's desktop. "" when the registry does not say.
func Public() string { look(); return public }

// dotNetLoaders begin the names of the variables with which .NET loads code
// that a variable names into every .NET program that starts: a profiler
// (COR_PROFILER, COR_PROFILER_PATH, and CORECLR_ for the newer .NET), any
// runtime setting (COMPlus_, DOTNET_, among them another runtime folder or a
// startup hook) and an AppDomain manager. PowerShell is a .NET program. An
// account's own environment may set them, like the folders.
var dotNetLoaders = []string{"COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "APPDOMAIN_MANAGER_"}

// Env is environ for a program whitehat starts: Windows' own folders put
// back as Windows says them, without PSModulePath, which Prefix sets, and
// without anything that has .NET load code of the account's choosing.
func Env(environ []string) []string {
	set := map[string]string{"SYSTEMROOT": "SystemRoot=" + Root(), "WINDIR": "windir=" + Root(), "COMSPEC": "ComSpec=" + filepath.Join(System32(), "cmd.exe"),
		"SYSTEMDRIVE": "SystemDrive=" + filepath.VolumeName(Root())}
	if pf := ProgramFiles(); pf != "" {
		set["PROGRAMFILES"], set["PROGRAMW6432"] = "ProgramFiles="+pf, "ProgramW6432="+pf
	}
	if f := ProgramFolders(); len(f) > 1 {
		set["PROGRAMFILES(X86)"] = "ProgramFiles(x86)=" + f[1]
	}
	if pd := ProgramData(); pd != "" {
		set["PROGRAMDATA"], set["ALLUSERSPROFILE"] = "ProgramData="+pd, "ALLUSERSPROFILE="+pd
	}
	out := make([]string, 0, len(environ)+len(set))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if _, mine := set[strings.ToUpper(k)]; mine || strings.EqualFold(k, "PSModulePath") || dotNetLoader(k) {
			continue
		}
		out = append(out, kv)
	}
	for _, kv := range set {
		out = append(out, kv)
	}
	return out
}

func dotNetLoader(name string) bool {
	u := strings.ToUpper(name)
	for _, p := range dotNetLoaders {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}

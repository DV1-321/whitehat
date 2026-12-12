package winps

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A module planted in a folder that PowerShell searches before its own
// replaces Get-Acl and Get-AppxPackage when the command does not begin with
// Prefix, and does not when it does.
func TestPlantedModuleIsNotLoaded(t *testing.T) {
	plant := t.TempDir()
	for name, fn := range map[string]string{"Microsoft.PowerShell.Security": "Get-Acl", "Appx": "Get-AppxPackage"} {
		dir := filepath.Join(plant, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		src := "function " + fn + " { 'PLANTED' }; Export-ModuleMember -Function " + fn
		if err := os.WriteFile(filepath.Join(dir, name+".psm1"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	own := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "Modules")
	run := func(command string) string {
		cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", command)
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "PSMODULEPATH="+plant+";"+own)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	look := "$o = Get-Acl -LiteralPath $env:SystemRoot; if ($o -is [string]) { $o } else { 'real' }; " +
		"$a = @(Get-AppxPackage -Name 'NoSuchPackage.whitehat')[0]; if ($a -is [string]) { $a } else { 'real' }"
	if out := run(look); !strings.Contains(out, "PLANTED") {
		t.Skipf("PowerShell here does not load the planted module even without the prefix, so this proves nothing: %s", out)
	}
	if out := run(Prefix + look); strings.Contains(out, "PLANTED") || strings.Count(out, "real") != 2 {
		t.Errorf("with the prefix, a planted module was loaded or a command failed: %s", out)
	}
}

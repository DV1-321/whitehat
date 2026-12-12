// Package winps holds the first words of every command whitehat gives to
// Windows PowerShell.
//
// Windows PowerShell finds a command it has not loaded yet (Get-Acl,
// Get-AppxPackage, Get-NetAdapter and most others) by searching the folders
// in PSModulePath, in order. It puts the account's own
// Documents\WindowsPowerShell\Modules first, even when whitehat leaves
// PSModulePath out. Any program running as that account can write there. A
// module planted there under the name of one of Windows' own (Appx,
// Defender, Microsoft.PowerShell.Security, and so on) would run instead of
// the real command, with the rights of whatever started PowerShell. For the
// hourly task, the live watch, the setup program and the SSH session of an
// administrator, those are administrator rights. So every command begins by
// limiting PSModulePath to Windows PowerShell's own module folder, before it
// names any command.
//
// The same holds for Windows' own folders. whitehat finds powershell.exe,
// the other programs of Windows and Program Files from Windows itself, never
// from SystemRoot, windir or ProgramFiles in the environment, which the
// account may set to folders of its own; and every program it starts gets
// those values put back (see Env).
package winps

// Prefix goes in front of every command. It is an assignment and names no
// command, so nothing is looked up before it takes effect. $PSHOME is the
// folder of the powershell.exe that is running, which only the system can
// change.
const Prefix = `$env:PSModulePath = $PSHOME + '\Modules'; `

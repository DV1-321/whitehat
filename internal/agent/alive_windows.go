package agent

import "syscall"

// processAlive reports whether a process with this number is running. When
// Windows will not say (the process belongs to another account), it counts as
// running: the mark of a round is then kept for its two hours, as before.
func processAlive(pid int) bool {
	const queryLimited, stillActive, badParameter = 0x1000, 259, syscall.Errno(87)
	h, err := syscall.OpenProcess(queryLimited, false, uint32(pid))
	if err != nil {
		return err != badParameter // 87: there is no such process
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if syscall.GetExitCodeProcess(h, &code) != nil {
		return true
	}
	return code == stillActive
}

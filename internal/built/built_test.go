package built

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The test program itself is a real program built with Go: its file must say
// its kind, its compiler and its protections, without being run.
func TestFileReadsARealProgram(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("only Windows and Linux program files are read")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := File(context.Background(), exe)
	if err != nil {
		t.Fatal(err)
	}
	if rep.GoVersion != runtime.Version() {
		t.Errorf("compiler %q, want %q", rep.GoVersion, runtime.Version())
	}
	switch runtime.GOOS {
	case "windows":
		if rep.Format != "pe" || rep.ASLR == "" || rep.DEP == "" || rep.CFG == "" {
			t.Errorf("a Windows program must say its protections: %+v", rep)
		}
	case "linux":
		if rep.Format != "elf" || rep.PIE == "" {
			t.Errorf("a Linux program must say its protections: %+v", rep)
		}
	}
	if len(rep.Lines()) < 3 {
		t.Errorf("the report in words is too short: %q", rep.Lines())
	}
}

// A file that is not a program, or only starts like one, gives an error and
// never a panic.
func TestFileRefusesWhatIsNotAProgram(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"text.exe":      []byte("just some words, long enough to have four bytes"),
		"empty.exe":     nil,
		"cut-pe.exe":    append([]byte("MZ"), bytes.Repeat([]byte{0xff}, 200)...),
		"cut-elf":       append([]byte("\x7fELF"), bytes.Repeat([]byte{0xff}, 200)...),
		"short-pe.exe":  []byte("MZ\x00\x00"),
		"short-elf.bin": []byte("\x7fELF"),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if rep, err := File(context.Background(), p); err == nil || rep != nil {
			t.Errorf("%s: read as a program: %+v", name, rep)
		}
	}
	if _, err := File(context.Background(), dir); err == nil {
		t.Error("a folder was read as a program")
	}
}

func TestFuses(t *testing.T) {
	// The row of switches sits past the first window of the search, and
	// straddles nothing: version 1, nine switches.
	wire := append([]byte(fuseSentinel), 1, 9)
	wire = append(wire, []byte("10r110011")...)
	file := append(bytes.Repeat([]byte{0xAB}, scanChunk+12345), wire...)
	file = append(file, bytes.Repeat([]byte{0xCD}, 5000)...)
	got, err := readFuses(context.Background(), bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"RunAsNode": "on", "EnableCookieEncryption": "off", "EnableNodeOptionsEnvironmentVariable": "removed",
		"EnableNodeCliInspectArguments": "on", "EnableEmbeddedAsarIntegrityValidation": "on", "OnlyLoadAppFromAsar": "off",
		"LoadBrowserProcessSpecificV8Snapshot": "off", "GrantFileProtocolExtraPrivileges": "on", "WasmTrapHandlers": "on"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}

	// A sentinel that ends exactly at a window's edge is still found.
	edge := append(bytes.Repeat([]byte{1}, scanChunk-len(fuseSentinel)), wire...)
	if got, _ := readFuses(context.Background(), bytes.NewReader(edge), int64(len(edge))); got["RunAsNode"] != "on" {
		t.Errorf("at a window's edge: %v", got)
	}
	// And one that straddles the edge.
	straddle := append(bytes.Repeat([]byte{1}, scanChunk-10), wire...)
	if got, _ := readFuses(context.Background(), bytes.NewReader(straddle), int64(len(straddle))); got["RunAsNode"] != "on" {
		t.Errorf("across a window's edge: %v", got)
	}
	// No row: unknown, not "off".
	none := bytes.Repeat([]byte{7}, 3*scanChunk)
	if got, err := readFuses(context.Background(), bytes.NewReader(none), int64(len(none))); got != nil || err != nil {
		t.Errorf("no row must be unknown: %v, %v", got, err)
	}
	// A cancelled search stops.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readFuses(ctx, bytes.NewReader(none), int64(len(none))); err == nil {
		t.Error("a cancelled search went on")
	}
}

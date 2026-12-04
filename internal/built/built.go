// Package built reads what a program file says about how it was built,
// without running it: the protections it was linked with, the Go modules
// compiled into it, and, for an Electron app, the switches that decide whether
// it will run somebody else's script as itself.
//
// These are the static readers of a reverse-engineering toolkit, and only
// those. Nothing here disassembles or decompiles, nothing starts or attaches
// to a program, and nothing looks for a new weakness: a report states which
// build-time protections are present, not whether a program can be exploited.
//
// A program file is a stranger's bytes. Every read is bounded, a malformed
// file gives an error or a shorter report and never a panic, and of the file's
// contents only the fixed fields of Report are kept.
package built

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// MaxFile is the largest file that is opened at all.
	MaxFile = 1 << 30
	// maxScan bounds the search for an Electron app's switches, which sit
	// somewhere in the middle of its program file.
	maxScan = 512 << 20
	// MaxModules bounds the modules kept of one program.
	MaxModules = 2000
	scanChunk  = 256 << 10
	// electronSize is the smallest program file searched for an Electron app's
	// switches when its folder does not already say it is one.
	electronSize = 64 << 20
)

// Module is one Go module compiled into a program.
type Module struct {
	Path    string
	Version string
}

// Report is what one program file says about how it was built. A protection
// is "yes", "no", or empty when the file does not say or the question does not
// apply to its kind.
type Report struct {
	Path   string
	Format string // "pe" (Windows) or "elf" (Linux)
	Bits   int

	// Windows programs.
	ASLR        string // loaded at a different address each time
	HighEntropy string // 64-bit only: the address is picked from the whole range
	DEP         string // data cannot be run as code
	CFG         string // calls through pointers are checked

	// Linux programs.
	PIE   string // loaded at a different address each time
	NX    string // the stack cannot be run as code
	RELRO string // "full", "partial" or "no": tables of addresses are read-only after start

	// Go programs name the compiler and every module they were built from.
	GoVersion  string
	GoMain     string
	Modules    []Module
	ModulesCut int // modules left out because the program names more than MaxModules

	// Electron apps carry a row of switches ("fuses") in the program file.
	Electron bool
	Fuses    map[string]string // name -> "on", "off" or "removed"
}

// FuseNames are the switches of an Electron app, in the order the file holds
// them (wire version 1).
var FuseNames = []string{
	"RunAsNode",
	"EnableCookieEncryption",
	"EnableNodeOptionsEnvironmentVariable",
	"EnableNodeCliInspectArguments",
	"EnableEmbeddedAsarIntegrityValidation",
	"OnlyLoadAppFromAsar",
	"LoadBrowserProcessSpecificV8Snapshot",
	"GrantFileProtocolExtraPrivileges",
	"WasmTrapHandlers",
}

// fuseSentinel introduces the switches in an Electron program file. It is
// followed by one byte for the version, one for the count, and one byte for
// each switch: '0' off, '1' on, 'r' removed.
const fuseSentinel = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"

// ErrNotProgram means the file is neither a Windows nor a Linux program.
var ErrNotProgram = errors.New("not a Windows or Linux program file")

// File reads one program file. It never runs it.
func File(ctx context.Context, path string) (rep *Report, err error) {
	// The parsers below are the standard library's and are written for hostile
	// input, but a report is not worth a crashed collection.
	defer func() {
		if p := recover(); p != nil {
			rep, err = nil, fmt.Errorf("the file could not be read as a program: %v", p)
		}
	}()
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > MaxFile {
		return nil, fmt.Errorf("larger than %d MB", MaxFile>>20)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size := st.Size()
	ra := io.NewSectionReader(f, 0, size)

	var magic [4]byte
	if _, err := ra.ReadAt(magic[:], 0); err != nil {
		return nil, ErrNotProgram
	}
	rep = &Report{Path: path}
	switch {
	case magic[0] == 'M' && magic[1] == 'Z':
		if err := readPE(ra, rep); err != nil {
			return nil, err
		}
	case bytes.Equal(magic[:], []byte(elf.ELFMAG)):
		if err := readELF(ra, rep); err != nil {
			return nil, err
		}
	default:
		return nil, ErrNotProgram
	}
	if info, err := buildinfo.Read(ra); err == nil && info != nil {
		rep.GoVersion = info.GoVersion
		rep.GoMain = info.Main.Path
		for _, d := range info.Deps {
			if d == nil {
				continue
			}
			if d.Replace != nil && d.Replace.Version != "" {
				d = d.Replace // what was compiled in is the replacement
			}
			if len(rep.Modules) >= MaxModules {
				rep.ModulesCut++
				continue
			}
			rep.Modules = append(rep.Modules, Module{Path: d.Path, Version: d.Version})
		}
		sort.Slice(rep.Modules, func(i, j int) bool { return rep.Modules[i].Path < rep.Modules[j].Path })
	}
	// An Electron app is known by the folder it sits in, or by the row of
	// switches in a program file as large as Electron's.
	rep.Electron = looksElectron(path)
	if (rep.Electron || size >= electronSize) && size <= maxScan {
		rep.Fuses, err = readFuses(ctx, ra, size)
		if err != nil {
			return rep, err
		}
		rep.Electron = rep.Electron || len(rep.Fuses) > 0
	}
	return rep, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Bits of DllCharacteristics and Characteristics in a Windows program's header.
const (
	peHighEntropy    = 0x0020
	peDynamicBase    = 0x0040
	peNXCompat       = 0x0100
	peGuardCF        = 0x4000
	peRelocsStripped = 0x0001
)

func readPE(ra io.ReaderAt, rep *Report) error {
	f, err := pe.NewFile(ra)
	if err != nil {
		return fmt.Errorf("not a readable Windows program: %w", err)
	}
	defer f.Close()
	rep.Format = "pe"
	var dll uint16
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		rep.Bits, dll = 64, oh.DllCharacteristics
	case *pe.OptionalHeader32:
		rep.Bits, dll = 32, oh.DllCharacteristics
	default:
		return errors.New("a Windows program file without the header that names its protections")
	}
	// A program asks for a new address each time with one bit, and Windows can
	// only give it one when the file still has its relocations.
	rep.ASLR = yesNo(dll&peDynamicBase != 0 && f.Characteristics&peRelocsStripped == 0)
	rep.DEP = yesNo(dll&peNXCompat != 0)
	rep.CFG = yesNo(dll&peGuardCF != 0)
	if rep.Bits == 64 {
		rep.HighEntropy = yesNo(dll&peHighEntropy != 0)
	}
	return nil
}

func readELF(ra io.ReaderAt, rep *Report) error {
	f, err := elf.NewFile(ra)
	if err != nil {
		return fmt.Errorf("not a readable Linux program: %w", err)
	}
	defer f.Close()
	rep.Format = "elf"
	rep.Bits = 32
	if f.Class == elf.ELFCLASS64 {
		rep.Bits = 64
	}
	switch f.Type {
	case elf.ET_DYN:
		rep.PIE = "yes"
	case elf.ET_EXEC:
		rep.PIE = "no"
	default:
		return nil // an object file or a core: the other questions do not apply
	}
	relro := false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			rep.NX = yesNo(p.Flags&elf.PF_X == 0)
		case elf.PT_GNU_RELRO:
			relro = true
		}
	}
	rep.RELRO = "no"
	if relro {
		rep.RELRO = "partial"
		now := false
		if v, err := f.DynValue(elf.DT_BIND_NOW); err == nil && len(v) > 0 {
			now = true
		}
		if v, err := f.DynValue(elf.DT_FLAGS); err == nil {
			for _, x := range v {
				now = now || elf.DynFlag(x)&elf.DF_BIND_NOW != 0
			}
		}
		if v, err := f.DynValue(elf.DT_FLAGS_1); err == nil {
			for _, x := range v {
				now = now || elf.DynFlag1(x)&elf.DF_1_NOW != 0
			}
		}
		if now {
			rep.RELRO = "full"
		}
	}
	return nil
}

// looksElectron says whether the program sits in an Electron app's folder:
// such an app keeps its own code in resources/app.asar, or resources/app,
// beside the program. Only the names are looked at.
func looksElectron(path string) bool {
	res := filepath.Join(filepath.Dir(path), "resources")
	for _, name := range []string{"app.asar", "app", "default_app.asar"} {
		if _, err := os.Stat(filepath.Join(res, name)); err == nil {
			return true
		}
	}
	return false
}

// readFuses finds the row of switches in an Electron program file. No row
// means the state is unknown, not that the switches are off.
func readFuses(ctx context.Context, ra io.ReaderAt, size int64) (map[string]string, error) {
	sentinel := []byte(fuseSentinel)
	buf := make([]byte, scanChunk+len(sentinel)+2+len(FuseNames))
	for off := int64(0); off < size; off += scanChunk {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := ra.ReadAt(buf, off)
		if n == 0 && err != nil {
			break
		}
		i := bytes.Index(buf[:n], sentinel)
		if i < 0 {
			continue
		}
		wire := buf[i+len(sentinel) : n]
		if len(wire) < 2 || wire[0] != 1 {
			return nil, nil // a version this reader has no names for
		}
		count := int(wire[1])
		out := map[string]string{}
		for k := 0; k < count && k < len(FuseNames) && 2+k < len(wire); k++ {
			switch wire[2+k] {
			case '0':
				out[FuseNames[k]] = "off"
			case '1':
				out[FuseNames[k]] = "on"
			case 'r':
				out[FuseNames[k]] = "removed"
			}
		}
		return out, nil
	}
	return nil, nil
}

// Weak lists, in plain words, the protections a program was built without.
// It is empty for a program that has them all, or that does not say.
func (r *Report) Weak() []string {
	var out []string
	if r.ASLR == "no" || r.PIE == "no" {
		out = append(out, "it is loaded at the same address every time")
	}
	if r.DEP == "no" || r.NX == "no" {
		out = append(out, "its data can be run as code")
	}
	return out
}

// Lines is the report in words, for a person.
func (r *Report) Lines() []string {
	show := func(v string) string {
		if v == "" {
			return "the file does not say"
		}
		return v
	}
	var out []string
	switch r.Format {
	case "pe":
		out = append(out, fmt.Sprintf("a %d-bit Windows program", r.Bits),
			"loaded at a different address each time (ASLR): "+show(r.ASLR),
			"data cannot be run as code (DEP): "+show(r.DEP),
			"calls through pointers are checked (CFG): "+show(r.CFG))
		if r.Bits == 64 {
			out = append(out, "address picked from the whole 64-bit range: "+show(r.HighEntropy))
		}
	case "elf":
		out = append(out, fmt.Sprintf("a %d-bit Linux program", r.Bits),
			"loaded at a different address each time (PIE): "+show(r.PIE),
			"the stack cannot be run as code (NX): "+show(r.NX),
			"address tables read-only after start (RELRO): "+show(r.RELRO))
	}
	if r.GoVersion != "" {
		line := fmt.Sprintf("built with %s from %d modules", r.GoVersion, len(r.Modules)+r.ModulesCut)
		if r.GoMain != "" {
			line += " (main module " + r.GoMain + ")"
		}
		out = append(out, line)
	}
	if r.Electron {
		if len(r.Fuses) == 0 {
			out = append(out, "an Electron app; its switches were not found, so their state is unknown")
		} else {
			var names []string
			for _, n := range FuseNames {
				if v, ok := r.Fuses[n]; ok {
					names = append(names, n+" "+v)
				}
			}
			out = append(out, "an Electron app with these switches: "+strings.Join(names, ", "))
		}
	}
	return out
}

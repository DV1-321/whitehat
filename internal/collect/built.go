package collect

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/built"
	"whitehat/internal/snapshot"
)

// How the programs of a host were built (internal/built). The collector reads
// the program files itself: osquery has no table for this. It reads only the
// files osquery just named as listening on a port or starting with the
// computer, never runs one, and keeps the fixed fields of a report and
// nothing else of a file.
const (
	// builtFiles bounds the program files read in one collection.
	builtFiles = 300
	// builtModules bounds the modules kept across all programs.
	builtModules = 6000
	// builtTime bounds the whole step.
	builtTime = 90 * time.Second

	builtSource = "file-headers"
	// BuiltAbout says, for "whitehat collect -list", what this step reads.
	BuiltAbout = "built, built_modules: how the programs that listen on a port or start with the computer were built\n  whitehat opens each program file itself, for reading only, and runs none. It keeps: which build-time protections the file has\n  (ASLR, DEP, CFG; PIE, NX, RELRO), the Go compiler and modules compiled into it, and an Electron app's switches.\n  At most 300 files and 90 seconds. Windows and Linux."
	builtQuery = "the headers of the program files that listen on a port or start with the computer: build-time protections, the Go modules compiled in, an Electron app's switches; no file is run"
)

// builtPaths picks the program files worth reading from what osquery said.
func builtPaths(s *snapshot.Snapshot) (paths []string, listens map[string]bool) {
	listens = map[string]bool{}
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	for _, row := range s.Rows("listening_ports") {
		if p := strings.TrimSpace(row["process_path"]); p != "" {
			listens[p] = true
			add(p)
		}
	}
	for _, row := range s.Rows("startup_items") {
		// A startup item can be a command line; of that only the program counts.
		if p := ProgramOnly(row["path"]); strings.HasSuffix(strings.ToLower(p), ".exe") {
			add(p)
		}
	}
	sort.Strings(paths)
	return paths, listens
}

// builtTables reads the program files and returns the two tables: one row for
// each program, and one for each Go module compiled into one.
func builtTables(ctx context.Context, s *snapshot.Snapshot) (programs, modules snapshot.Table) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, builtTime)
	defer cancel()
	programs = snapshot.Table{Source: builtSource, Query: builtQuery, Rows: []map[string]string{}}
	modules = snapshot.Table{Source: builtSource, Query: builtQuery, Rows: []map[string]string{}}
	paths, listens := builtPaths(s)
	left := 0
	for i, p := range paths {
		if i >= builtFiles || ctx.Err() != nil {
			left = len(paths) - i
			break
		}
		rep, err := built.File(ctx, p)
		if rep == nil {
			if err != built.ErrNotProgram {
				programs.Rows = append(programs.Rows, map[string]string{"path": p, "error": firstLine(err.Error())})
			}
			continue
		}
		row := map[string]string{
			"path": p, "format": rep.Format, "bits": fmt.Sprint(rep.Bits),
			"aslr": rep.ASLR, "high_entropy": rep.HighEntropy, "dep": rep.DEP, "cfg": rep.CFG,
			"pie": rep.PIE, "nx": rep.NX, "relro": rep.RELRO,
			"go": rep.GoVersion, "go_main": rep.GoMain,
		}
		if listens[p] {
			row["listens"] = "yes"
		}
		if rep.Electron {
			row["electron"] = "yes"
			for name, v := range rep.Fuses {
				row["fuse_"+name] = v
			}
		}
		if err != nil {
			row["error"] = firstLine(err.Error())
		}
		for k, v := range row {
			if v == "" {
				delete(row, k)
			}
		}
		programs.Rows = append(programs.Rows, row)
		for _, m := range rep.Modules {
			if len(modules.Rows) >= builtModules {
				modules.Error = fmt.Sprintf("more than %d modules; the rest were left out", builtModules)
				break
			}
			modules.Rows = append(modules.Rows, map[string]string{"path": p, "module": m.Path, "version": m.Version})
		}
	}
	if left > 0 {
		programs.Rows = append(programs.Rows, map[string]string{"path": "", "error": fmt.Sprintf("%d more program files were not read (limit of %d files or %s)", left, builtFiles, builtTime)})
	}
	programs.Millis = time.Since(start).Milliseconds()
	return programs, modules
}

// builtHere says whether this collection is of the machine it runs on, with
// the full pack: only then do the paths osquery named point at files here.
func builtHere(opt Options) bool {
	return opt.Queries == nil && opt.Platform == runtime.GOOS && (opt.Platform == windows || opt.Platform == linux)
}

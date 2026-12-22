package decide

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
)

// An answer "I expect this" takes a finding out of the open ones, so whoever
// can write one can hide a finding. The environment folder can be written by
// any program running as the owner. An answer given there therefore only
// waits (Decision.Pending) until the owner confirms it in a window that runs
// with administrator rights, which such a program cannot type into; the
// confirmed answers are kept where only administrators can change them (see
// admindir), one file for each environment folder. Several answers take one
// confirmation. "I do not expect this" and an answer given on another device
// set nothing aside and stay where they were.

var (
	// OwnDir is the administrators-only folder. The command sets it; without
	// it (tests, tools) an answer counts as it is written.
	OwnDir func() string
	// Elevated says whether this run has administrator rights.
	Elevated func() bool

	ownEnsure  = admindir.Ensure
	ownProblem = admindir.Problem
)

const forgotten = "forgotten.txt"

// ledger is the file of confirmed answers for the environment folder env, or
// "" when answers are not confirmed here.
func ledger(env string) string {
	if OwnDir == nil {
		return ""
	}
	base := OwnDir()
	abs, err := filepath.Abs(env)
	if base == "" || err != nil {
		return ""
	}
	abs = filepath.Clean(abs)
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(base, "decisions-"+hex.EncodeToString(sum[:8])+".jsonl")
}

func elevated() bool { return Elevated != nil && Elevated() }

// needsConfirming reports whether an answer is of the kind that sets a
// finding aside.
func needsConfirming(d Decision) bool { return d.Verdict == "expected" && d.Via == "" }

func readFile(path string) ([]Decision, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Decision
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var d Decision
		if json.Unmarshal(sc.Bytes(), &d) == nil && idRe.MatchString(d.ID) && ValidVerdict(d.Verdict) {
			out = append(out, d)
		}
	}
	return out, sc.Err()
}

// confirmed reads the confirmed answers. A file that someone other than an
// administrator could have written gives none.
func confirmed(env string) []Decision {
	path := ledger(env)
	if path == "" {
		return nil
	}
	if _, err := os.Lstat(path); err != nil || ownProblem(path) != "" {
		return nil
	}
	readable(path)
	ds, _ := readFile(path)
	var out []Decision
	for _, d := range ds {
		if needsConfirming(d) {
			out = append(out, d)
		}
	}
	return out
}

// gone are the confirmed answers the owner took back. Taking one back only
// opens a finding again, so it needs no confirmation.
func gone(env string) map[string]bool {
	out := map[string]bool{}
	b, _ := os.ReadFile(filepath.Join(env, Dir, forgotten))
	for _, id := range strings.Fields(string(b)) {
		out[id] = true
	}
	return out
}

// Load reads every decision, oldest first. An environment without any gives
// none; a line that cannot be read is left out. Where answers are confirmed,
// an "I expect this" that has not been is marked Pending.
func Load(env string) ([]Decision, error) {
	own, err := readFile(filepath.Join(env, Dir, file))
	if err != nil || ledger(env) == "" {
		return own, err
	}
	left := gone(env)
	seen := map[string]bool{}
	var out []Decision
	for _, d := range confirmed(env) {
		if !left[d.ID] && !seen[d.ID] {
			seen[d.ID] = true
			out = append(out, d)
		}
	}
	for _, d := range own {
		if seen[d.ID] {
			continue
		}
		d.Pending = needsConfirming(d)
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// Waiting lists the answers that wait for the owner's confirmation.
func Waiting(env string) []Decision {
	ds, _ := Load(env)
	var out []Decision
	for _, d := range ds {
		if d.Pending {
			out = append(out, d)
		}
	}
	return out
}

// Confirm keeps exactly these answers, as they were shown to the owner, where
// only administrators can change them. It needs administrator rights.
func Confirm(env string, shown []Decision) error {
	path := ledger(env)
	if path == "" {
		return fmt.Errorf("the system does not say where whitehat's own files go, so the answers could not be kept")
	}
	if err := ownEnsure(filepath.Dir(path)); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		if why := ownProblem(path); why != "" {
			return fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not add to it. Look at it, and delete it from a window opened as administrator if you want whitehat to start a new one", path, why)
		}
	}
	var buf bytes.Buffer
	for _, d := range shown {
		if !needsConfirming(d) || !idRe.MatchString(d.ID) {
			continue
		}
		if d.Standing && d.Severity == "critical" {
			d.Standing = false
		}
		d.Pending = false
		line, err := json.Marshal(d)
		if err != nil {
			return err
		}
		buf.Write(append(line, '\n'))
	}
	f, err := safefile.Append(path, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	readable(path)
	return nil
}

// readable lets every account read the confirmed answers, as Users may read
// them on Windows: the owner's own runs of whitehat, without administrator
// rights, then count them too, and can take one back. Only a run with
// administrator rights can change that, and only for a file nobody else could
// have written. A file written 0640 by an earlier version is opened up so.
func readable(path string) {
	if runtime.GOOS == "windows" || !elevated() {
		return
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o044 == 0o044 || ownProblem(path) != "" {
		return
	}
	os.Chmod(path, st.Mode().Perm()|0o044)
}

// forget takes a confirmed answer back: its ID is noted in the environment
// folder, and Load leaves it out from then on.
func forget(env, id string) error {
	f, err := safefile.Append(filepath.Join(env, Dir, forgotten), 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(id + "\n")); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

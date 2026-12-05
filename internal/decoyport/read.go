package decoyport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// The readers below are for the watch, doctor and the assessment. Those may
// run elevated, and the two files are in a folder that other programs can
// write to. So every field is checked against the form this package writes,
// and what does not fit is dropped, never passed on.

const (
	// MaxLine is the longest line of the trip log that is read; this package
	// writes lines of a few hundred bytes.
	MaxLine = 4 << 10
	// MaxTripsRead is the most trips ReadTrips returns.
	MaxTripsRead = 256

	maxStatusBytes = 16 << 10
	// StaleAfter is how old a heartbeat may be before the decoy port is taken
	// to have stopped.
	StaleAfter = 3 * time.Minute
)

var (
	versionRe = regexp.MustCompile(`^[0-9A-Za-z.+_-]{0,40}$`)
	sumRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sampleRe  = regexp.MustCompile(`^([0-9a-f]{2}){0,64}$`)

	earliest = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	latest   = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

func sane(t time.Time) bool { return t.After(earliest) && t.Before(latest) }

// strict reads b as exactly one JSON value into v: no field this package
// does not write, and nothing after it.
func strict(b []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

// tail returns at most limit bytes from the end of a plain file, and whether
// they begin at the file's first byte.
func tail(path string, limit int64) (b []byte, whole bool, err error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, errors.New(filepath.Base(path) + " is not a plain file; it was not read")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	from := st.Size() - limit
	if from < 0 {
		from = 0
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return nil, false, err
	}
	b, err = io.ReadAll(io.LimitReader(f, limit))
	return b, from == 0, err
}

func validTrip(t Trip) bool {
	a, err := netip.ParseAddr(t.Source)
	if err != nil || !a.Is4() || a.IsUnspecified() || a.String() != t.Source {
		return false
	}
	if !sane(t.At) || !listed(t.Port) || t.Bytes < 0 || t.Bytes > MaxRead {
		return false
	}
	if !sumRe.MatchString(t.SHA256) || !sampleRe.MatchString(t.Sample) || len(t.Sample) != 2*min(t.Bytes, SampleBytes) {
		return false
	}
	if t.Bytes <= SampleBytes {
		// The whole of what was read is in the sample, so the two must agree.
		raw, err := hex.DecodeString(t.Sample)
		if err != nil {
			return false
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != t.SHA256 {
			return false
		}
	}
	return true
}

// ReadTrips returns the trips in the last n lines of the log (n is cut to
// MaxTripsRead), oldest first, and how many of those lines were dropped: too
// long, not in the form this package writes, or with a field out of range.
// No log yet is no trips and no error. The older copy, put aside when the
// log was full, is not read.
func ReadTrips(env string, n int) (trips []Trip, dropped int, err error) {
	if n <= 0 {
		return nil, 0, nil
	}
	if n > MaxTripsRead {
		n = MaxTripsRead
	}
	b, whole, err := tail(filepath.Join(env, LogName), int64(n+1)*MaxLine)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	lines := bytes.Split(b, []byte{'\n'})
	if !whole {
		lines = lines[1:] // the rest of a line that began before what was read
	}
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for _, l := range lines {
		var t Trip
		if len(l) > MaxLine || !strict(l, &t) || !validTrip(t) {
			dropped++
			continue
		}
		t.At = t.At.UTC()
		trips = append(trips, t)
	}
	return trips, dropped, nil
}

func validStatus(st Status) bool {
	if !sane(st.At) || !sane(st.Since) || st.At.Before(st.Since) || st.PID < 0 || !versionRe.MatchString(st.Version) {
		return false
	}
	if len(st.Addresses) == 0 || len(st.Addresses) > MaxAddrs || st.AddressesSkipped < 0 || st.AddressesSkipped > 1024 {
		return false
	}
	for _, s := range st.Addresses {
		a, err := netip.ParseAddr(s)
		if err != nil || !bindable(a) || a.String() != s {
			return false
		}
	}
	want := make([]uint16, 0, MaxPorts)
	for _, p := range st.Ports {
		if !listed(p) {
			return false
		}
		want = append(want, uint16(p))
	}
	return CheckPorts(want) == nil
}

// LoadStatus reads the heartbeat. The error is os.ErrNotExist (see
// errors.Is) when no decoy port has run here, and says only that the file
// does not fit when it is not what this package writes.
func LoadStatus(env string) (Status, error) {
	b, whole, err := tail(filepath.Join(env, StatusName), maxStatusBytes+1)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if !whole || len(b) > maxStatusBytes || !strict(b, &st) || !validStatus(st) {
		return Status{}, errors.New(StatusName + " is not in the form the decoy port writes; it was not used")
	}
	st.At, st.Since = st.At.UTC(), st.Since.UTC()
	return st, nil
}

// Running reports whether the heartbeat is recent enough to believe the
// decoy port still listens.
func Running(st Status, now time.Time) bool {
	return !st.Stopped && !now.Before(st.At.Add(-time.Minute)) && now.Sub(st.At) < StaleAfter
}

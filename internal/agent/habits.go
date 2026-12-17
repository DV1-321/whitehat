package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"whitehat/internal/safefile"
)

// Habits are what the agent has learned happens regularly between the hosts
// of the charter: for now, which host signs in to which over SSH, and how
// often. An assessment measures them (internal/assess, Habit); a round
// remembers them here and says when one changes:
//
//   - a host that never signed in to another by program now does;
//   - one does it at least four times as often, or a quarter as often;
//   - one that did it by program has been quiet for a day.
//
// The rule is fixed and no model takes part. Only what a program does is
// compared (ten or more an hour): a person signing in by hand now and then is
// not a habit. A change is said for 7 days and is then what whitehat knows.

// HabitsFile is where the round keeps them, in the agent's folder.
const HabitsFile = "habits.json"

const (
	// habitRegular is how often an hour something happens before it is a
	// program's doing.
	habitRegular = 10.0
	// habitFactor is how many times more or less often counts as a change.
	habitFactor = 4.0
	// habitQuiet is how long a program's habit may pause.
	habitQuiet = 24 * time.Hour
	// habitSaid is how long a change is on the list.
	habitSaid = 7 * 24 * time.Hour
	// habitKept is how long a habit that no inventory shows is remembered.
	habitKept = 90 * 24 * time.Hour
)

// Habit is one remembered habit.
type Habit struct {
	Key     string    `json:"key"`
	Host    string    `json:"host"`
	About   string    `json:"about"`
	PerHour float64   `json:"per_hour"`
	Since   time.Time `json:"since"` // when a round first noted it
	Seen    time.Time `json:"seen"`  // the inventory that last showed it
	Last    time.Time `json:"last"`  // the last time it happened
	Quiet   bool      `json:"quiet,omitempty"`
	// The newest change: new, more, less or quiet.
	Changed   string    `json:"changed,omitempty"`
	ChangedAt time.Time `json:"changed_at,omitempty"`
	Was       float64   `json:"was,omitempty"`
}

// Measured is a habit as the newest assessment measured it.
type Measured struct {
	Key, Host, About string
	PerHour          float64
	Last, At         time.Time
}

type habitsFile struct {
	// Assessed is the assessment that was compared last, so that the same
	// one is not compared twice.
	Assessed time.Time `json:"assessed"`
	// Hosts are the hosts whose habits a round has read, with the first time.
	Hosts  map[string]time.Time `json:"hosts"`
	Habits []Habit              `json:"habits"`
}

func loadHabits(env string) (habitsFile, bool) {
	var f habitsFile
	p := filepath.Join(env, Dir, HabitsFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return f, false
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &f) != nil {
		return habitsFile{}, false
	}
	return f, true
}

// Habits reads what the rounds remember.
func Habits(env string) []Habit {
	f, _ := loadHabits(env)
	return f.Habits
}

// SyncHabits compares what the newest assessment measured with what the
// rounds remember, notes the changes and returns how many are new. read
// lists the hosts the assessment could measure. The first time a host is
// read, its habits are only noted.
func SyncHabits(env string, seen []Measured, read []string, assessed, now time.Time) (changes int, err error) {
	f, had := loadHabits(env)
	if assessed.IsZero() || (had && !assessed.After(f.Assessed)) || (len(read) == 0 && !had) {
		return 0, nil
	}
	if f.Hosts == nil {
		f.Hosts = map[string]time.Time{}
	}
	readNow := map[string]bool{}
	for _, h := range read {
		readNow[h] = true
	}
	at := map[string]int{}
	for i, h := range f.Habits {
		at[h.Key] = i
	}
	shown := map[string]bool{}
	change := func(h *Habit, kind string, was float64) {
		h.Changed, h.ChangedAt, h.Was = kind, now, was
		changes++
	}
	for _, m := range seen {
		if !readNow[m.Host] || m.Key == "" {
			continue
		}
		shown[m.Key] = true
		i, ok := at[m.Key]
		if !ok {
			h := Habit{Key: m.Key, Host: m.Host, About: m.About, PerHour: m.PerHour, Since: now, Seen: m.At, Last: m.Last}
			if _, known := f.Hosts[m.Host]; known && m.PerHour >= habitRegular {
				change(&h, "new", 0)
			}
			f.Habits = append(f.Habits, h)
			continue
		}
		h := &f.Habits[i]
		h.About, h.Seen = m.About, m.At
		if m.Last.After(h.Last) {
			h.Last = m.Last
		}
		was := h.PerHour
		switch {
		case was >= habitRegular && !m.Last.IsZero() && m.At.Sub(m.Last) > habitQuiet:
			// The log still holds the old sign-ins, but none is recent.
			if !h.Quiet {
				h.Quiet = true
				change(h, "quiet", was)
			}
			continue
		case h.Quiet:
			h.Quiet = false // it is back; that is what whitehat knew
		case m.PerHour >= habitRegular && m.PerHour >= was*habitFactor:
			change(h, "more", was)
			h.PerHour = m.PerHour
			continue
		case was >= habitRegular && m.PerHour <= was/habitFactor:
			change(h, "less", was)
			h.PerHour = m.PerHour
			continue
		}
		// No change: let what is remembered follow slowly.
		h.PerHour = (was + m.PerHour) / 2
	}
	// A program's habit that the newest inventory of its host no longer shows.
	var keep []Habit
	for _, h := range f.Habits {
		if readNow[h.Host] && !shown[h.Key] {
			if h.PerHour >= habitRegular && !h.Quiet {
				h.Quiet = true
				change(&h, "quiet", h.PerHour)
			} else if !h.Quiet && h.PerHour < habitRegular {
				h.PerHour = 0
			}
		}
		if seen := h.Seen; !seen.IsZero() && now.Sub(seen) > habitKept {
			continue
		}
		keep = append(keep, h)
	}
	for _, h := range read {
		if _, ok := f.Hosts[h]; !ok {
			f.Hosts[h] = now
		}
	}
	f.Habits, f.Assessed = keep, assessed
	sort.SliceStable(f.Habits, func(i, j int) bool { return f.Habits[i].Key < f.Habits[j].Key })
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := safefile.MkdirAll(filepath.Join(env, Dir), 0o750); err != nil {
		return 0, err
	}
	return changes, safefile.Write(filepath.Join(env, Dir, HabitsFile), append(b, '\n'), 0o640)
}

// rate says how often, in words.
func rate(perHour float64) string {
	switch {
	case perHour >= 10:
		return fmt.Sprintf("about %.0f an hour", perHour)
	case perHour >= 1:
		return fmt.Sprintf("about %.1f an hour", perHour)
	case perHour*24 >= 1:
		return fmt.Sprintf("about %.0f a day", perHour*24)
	}
	return "less than one a day"
}

// HabitChanges are the changes a round noted in the last 7 days, in words for
// the agent's list, for the hosts given.
func HabitChanges(env string, hosts map[string]bool, now time.Time) []string {
	var out []string
	for _, h := range Habits(env) {
		if h.Changed == "" || !hosts[h.Host] || now.Sub(h.ChangedAt) > habitSaid {
			continue
		}
		on := h.ChangedAt.UTC().Format("2006-01-02")
		switch h.Changed {
		case "new":
			out = append(out, fmt.Sprintf("%s began, %s (noted on %s). No inventory showed them before, and that often is a program's doing.", h.About, rate(h.PerHour), on))
		case "more":
			out = append(out, fmt.Sprintf("%s are now %s; they were %s (noted on %s).", h.About, rate(h.PerHour), rate(h.Was), on))
		case "less":
			out = append(out, fmt.Sprintf("%s are now %s; they were %s (noted on %s).", h.About, rate(h.PerHour), rate(h.Was), on))
		case "quiet":
			last := "the server's log holds none any more"
			if !h.Last.IsZero() {
				last = "the last was on " + h.Last.UTC().Format("2006-01-02 15:04 UTC")
			}
			out = append(out, fmt.Sprintf("%s have stopped: they were %s, and %s (noted on %s). The program that made them is not running, or cannot reach that host.", h.About, rate(h.Was), last, on))
		}
	}
	return out
}

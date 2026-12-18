package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/notify"
	"whitehat/internal/report"
	"whitehat/internal/safefile"
)

// backupsTold is the record of the last phone message about stopped backups,
// in the agent folder: the newest backup the finding named then. A message is
// sent once for each stop, not every round.
const backupsTold = "backups-told.json"

type toldBackups struct {
	Newest string    `json:"newest"`
	At     time.Time `json:"at"`
}

// tellBackups sends one phone message when the backups of this computer
// stopped: in the first round whose assessment shows the finding
// backup/<this computer>/stale open, and again only after the backups ran
// and stopped once more. Nothing read from the computer goes into the
// message: it is notify's fixed words with the number of days.
func tellBackups(ctx context.Context, env string, now time.Time) (agent.Step, bool) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil || c.Rules.Notifications != "urgent" {
		return agent.Step{}, false
	}
	if _, ok := notify.Load(env); !ok {
		return agent.Step{}, false
	}
	local := fix.LocalHost(env, c, now)
	findings, err := fix.Latest(env)
	if local == "" || err != nil {
		return agent.Step{}, false
	}
	return tellBackupsOf(ctx, env, local, findings, report.NotOpen(env, findings, now), now)
}

// tellBackupsOf is tellBackups for this computer's name in the charter and the
// newest assessment's findings; notOpen says why one is not open.
func tellBackupsOf(ctx context.Context, env, local string, findings []assess.Finding, notOpen func(assess.Finding) string, now time.Time) (agent.Step, bool) {
	path := filepath.Join(env, "agent", backupsTold)
	var told toldBackups
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &told)
	}
	var stale *assess.Finding
	for i := range findings {
		if findings[i].Key == "backup/"+local+"/stale" && notOpen(findings[i]) == "" {
			stale = &findings[i]
		}
	}
	if stale == nil {
		// The backups run again (or the owner expects this): the next stop is
		// told again.
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return agent.Step{}, false
		}
		return agent.Step{}, false
	}
	days, _ := strconv.Atoi(stale.Facts["days"])
	newest := stale.Facts["newest"]
	if days <= 0 || newest == told.Newest {
		return agent.Step{}, false // never finished one (that finding says so), or told already
	}
	tellAway(ctx, env, notify.Backups, days)
	raw, _ := json.Marshal(toldBackups{Newest: newest, At: now})
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err == nil {
		_ = safefile.Write(path, raw, 0o640)
	}
	return agent.Step{ID: "told", Why: "the backups of this computer stopped", OK: true, Note: strconv.Itoa(days) + " days since the newest"}, true
}

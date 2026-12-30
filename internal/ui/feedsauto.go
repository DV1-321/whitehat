package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/report"
	"whitehat/internal/safefile"
)

// Automatic threat-data updates.
//
// While "whitehat ui" runs, it downloads the threat data by itself: once at
// start and then at the interval the person picked on the page. It runs the
// same fixed "whitehat feeds update" a button used to run, so the same
// rules hold: publisher addresses only, nothing about the hosts is sent, and
// a failed download never replaces a good copy. A source that has not changed
// answers "not modified" and is not downloaded again.
//
// The interval is one of feedChoices and nothing else; it is kept in the
// threat-data folder so it survives a restart of the page.

// feedChoices are the allowed minutes between updates. The first is the default.
var feedChoices = []int{5, 10, 30, 60, 1440}

const feedsSettingFile = "auto-update.json"

type feedsSetting struct {
	Minutes int `json:"minutes"`
}

func feedLabel(minutes int) string {
	switch {
	case minutes == 60:
		return "60 minutes"
	case minutes%1440 == 0:
		return strconv.Itoa(minutes/60) + " hours"
	}
	return strconv.Itoa(minutes) + " minutes"
}

func feedAllowed(minutes int) bool {
	for _, c := range feedChoices {
		if c == minutes {
			return true
		}
	}
	return false
}

// feedsEvery returns the chosen minutes between updates. A missing, unreadable
// or out-of-list setting means the default.
func (s *Server) feedsEvery() int {
	var v feedsSetting
	b, err := os.ReadFile(filepath.Join(s.Data, feedsSettingFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return feedChoices[0]
	case err != nil || json.Unmarshal(b, &v) != nil:
		// A read that met the file mid-write keeps the last value set or
		// read, not the default.
		if m := int(s.feedEvery.Load()); feedAllowed(m) {
			return m
		}
		return feedChoices[0]
	case !feedAllowed(v.Minutes):
		return feedChoices[0]
	}
	s.feedEvery.Store(int64(v.Minutes))
	return v.Minutes
}

func (s *Server) setFeedsEvery(minutes int) error {
	if !feedAllowed(minutes) {
		return fmt.Errorf("not one of the offered intervals")
	}
	if err := safefile.MkdirAll(s.Data, 0o750); err != nil {
		return err
	}
	// Noted before the file is written, so a read that meets the file
	// half-written uses the new value (see feedsEvery).
	s.feedEvery.Store(int64(minutes))
	b, _ := json.Marshal(feedsSetting{Minutes: minutes})
	return safefile.Write(filepath.Join(s.Data, feedsSettingFile), append(b, '\n'), 0o640)
}

// feedsView is what the page shows about the automatic updates.
func (s *Server) feedsView() *report.FeedsAuto {
	every := s.feedsEvery()
	v := &report.FeedsAuto{Every: feedLabel(every)}
	for _, c := range feedChoices {
		v.Choices = append(v.Choices, report.FeedsChoice{Minutes: c, Label: feedLabel(c), Current: c == every})
	}
	s.feedMu.Lock()
	v.Last = s.feedNote
	s.feedMu.Unlock()
	return v
}

// updateFeeds runs one update and records what it did. It waits for a running
// button to finish, so two whitehat commands never write at the same time.
func (s *Server) updateFeeds(ctx context.Context) {
	s.busy.Lock()
	s.itself.Store(true)
	run, cancel := context.WithTimeout(ctx, 15*time.Minute)
	out, err := s.exec(run, []string{"feeds", "update", "-data", s.Data})
	cancel()
	s.itself.Store(false)
	s.busy.Unlock()
	at := s.now()
	note := "Last check " + at.Format("2006-01-02 15:04 UTC") + ": "
	failed := strings.Count(out, "FAILED")
	switch {
	case err != nil && failed == 0:
		note += "it did not work; the copies already here stay in use. Threat data status shows more."
	case failed > 0:
		note += fmt.Sprintf("%d of the sources could not be fetched; their previous copies stay in use. Threat data status shows which.", failed)
	case strings.Contains(out, "updated ("):
		note += "new data arrived. Press Re-assess now to use it."
	default:
		note += "nothing new."
	}
	s.feedMu.Lock()
	s.feedAt, s.feedNote = at, note
	s.feedMu.Unlock()
}

// AutoFeeds updates the threat data now and then at the chosen interval, until
// ctx ends. The interval is read again every few seconds, so a change on the
// page takes effect without a restart.
func (s *Server) AutoFeeds(ctx context.Context) {
	for ctx.Err() == nil {
		s.updateFeeds(ctx)
		for {
			// The clock is read before the setting: a new interval is saved
			// before time can pass under it, so this order never pairs a new
			// time with an old interval.
			now := s.now()
			s.feedMu.Lock()
			due := s.feedAt.Add(time.Duration(s.feedsEvery()) * time.Minute)
			s.feedMu.Unlock()
			if !now.Before(due) {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(feedPoll):
			}
		}
	}
}

// feedPoll is how often the waiting loop looks at the clock and the setting.
var feedPoll = 10 * time.Second

// feedsEveryPress handles a press on one of the interval buttons.
func (s *Server) feedsEveryPress(value string) *report.ActionResult {
	res := &report.ActionResult{Title: "Threat data updates"}
	minutes, err := strconv.Atoi(value)
	if err == nil {
		err = s.setFeedsEvery(minutes)
	}
	if err != nil {
		res.Output, res.Failed = "That interval was not saved: "+err.Error(), true
		return res
	}
	res.Output = "Threat data is now updated every " + feedLabel(minutes) + " while this page is running."
	return res
}

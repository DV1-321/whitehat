package report

import (
	"bytes"
	"regexp"
	"time"
)

// Reports and findings carry their times in UTC, so that a file means the
// same on every computer it is copied to. A page somebody is reading on their
// own computer says them in that computer's time.

// utcStamp is a time as whitehat's texts write it for a person.
var utcStamp = regexp.MustCompile(`\b(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2})(:\d{2})? UTC\b`)

// kept are the parts of a page whose text is not for reading: what a tag
// holds in its attributes, and a command or a form field to copy as it is.
var kept = regexp.MustCompile(`(?is)<(code|textarea|script|style)\b.*?</(code|textarea|script|style)>|<[^>]*>`)

// timesNote is the place in a page where LocalTimes says what it did.
const timesNote = `<span id="times"></span>`

// LocalTimes rewrites the times in a rendered page from UTC to loc: "2026-03-
// 01 17:30 UTC" becomes "2026-03-01 09:30". Tags, their attributes and
// commands shown to be copied are left as they are, so no link, form value or
// command changes. Where the page has the mark for it, a line says which time
// the page shows.
func LocalTimes(page []byte, loc *time.Location) []byte {
	if loc == nil {
		loc = time.Local
	}
	var out bytes.Buffer
	last := 0
	text := func(b []byte) {
		out.Write(utcStamp.ReplaceAllFunc(b, func(m []byte) []byte {
			s := utcStamp.FindSubmatch(m)
			layout := "2006-01-02 15:04"
			if len(s[3]) > 0 {
				layout += ":05"
			}
			t, err := time.ParseInLocation(layout, string(s[1])+" "+string(s[2])+string(s[3]), time.UTC)
			if err != nil {
				return m
			}
			return []byte(t.In(loc).Format(layout))
		}))
	}
	for _, at := range kept.FindAllIndex(page, -1) {
		text(page[last:at[0]])
		out.Write(page[at[0]:at[1]])
		last = at[1]
	}
	text(page[last:])
	zone, _ := time.Now().In(loc).Zone()
	return bytes.Replace(out.Bytes(), []byte(timesNote), []byte("Times are in this computer's time ("+zone+")."), 1)
}

package assess

import (
	"fmt"
	"strings"
	"time"

	"whitehat/internal/alarmtest"
	"whitehat/internal/antivirus"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// alarmStale is how old the last alarm test may be before its parts are no
// longer read as how things are now. The test runs weekly, and again the next
// day after a failure.
const alarmStale = 15 * 24 * time.Hour

// alarmTest reads the weekly alarm test a host ran on itself
// (internal/alarmtest): the antivirus that did not take its test file, a live
// watch that did not notice a new account, a phone message that did not get
// there, and a test account that is still there. Whether something works is
// read from what the test did, not from a setting: a setting can say "on"
// for something that does not work.
func (r *run) alarmTest(h charter.Host, s *snapshot.Snapshot) {
	const name = "alarm test"
	rows := s.Rows(alarmtest.Table)
	rec, ok := alarmtest.FromRows(rows)
	weekly := r.in.Charter.Rules.LiveDrill == "weekly"
	switch {
	case !ok && !s.Has(alarmtest.Table):
		return // collected by a version that does not send it
	case !ok && weekly:
		r.check(h.Name, name, "skip", "the charter asks for the weekly alarm test and none is recorded on this host yet; whitehat's hourly task runs it the first hour it can")
		return
	case !ok:
		r.check(h.Name, name, "skip", "no alarm test is recorded on this host (the charter does not ask for one)")
		return
	}
	ev := r.snapEv(s, alarmtest.Table)
	when := rec.At.UTC().Format("2006-01-02 15:04 UTC")
	if age := s.CollectedAt.Sub(rec.At); age > alarmStale {
		r.check(h.Name, name, "skip", "the last alarm test was on "+when+", too long ago to say how things are now")
		if weekly {
			r.add(Finding{
				Key: "alarmtest/" + h.Name + "/not-run", Host: h.Name, Category: "alarm-test", Severity: "low",
				Title:  "The weekly alarm test has not run on " + h.Name + " since " + rec.At.UTC().Format("2006-01-02"),
				Detail: fmt.Sprintf("The charter asks for an alarm test every week, and the last one on %s was %d days before this inventory. whitehat's hourly task runs it; that task may not be running there, or it is not allowed to act there.", h.Name, int(age.Hours()/24)),
				Recommendation: "On " + h.Name + ", press \"Start with this computer\" on whitehat's page (Windows asks once), or run: whitehat tasks -register. " +
					"To run the test now, run from a window opened as administrator: whitehat alarmtest",
				Evidence:  []string{ev, "charter:rules"},
				Substance: []string{"the weekly alarm test has not run"},
			})
		}
		return
	}

	var pass, fail, other []string
	for _, p := range rec.Parts {
		if p.Name == alarmtest.Antivirus && p.Result == alarmtest.Failed && s.Platform == "windows" {
			// A test made by a version that did not yet know that the
			// antivirus on here leaves the test file alone by choice.
			if ok, why := antivirus.TestFileTests(onAntivirus(s)); !ok {
				p.Result, p.Why = alarmtest.Untried, why+"; the test that left the file anyway was made before whitehat knew this"
			}
		}
		line := p.Name + " " + p.Result
		switch p.Result {
		case alarmtest.Passed:
			pass = append(pass, p.Name)
		case alarmtest.Failed:
			fail = append(fail, line)
		default:
			other = append(other, line+" ("+p.Why+")")
		}
		if p.Result != alarmtest.Failed && !(p.Name == alarmtest.Phone && p.Result == alarmtest.Untried) {
			continue
		}
		f := alarmFinding(h, s, p, when)
		if f.Key == "" {
			continue
		}
		f.Evidence = []string{ev}
		r.add(f)
	}
	for _, a := range rec.Left {
		r.add(Finding{
			Key: "alarmtest/" + h.Name + "/account-left/" + a, Host: h.Name, Category: "alarm-test", Severity: "medium",
			Title:  "The alarm test's account " + a + " is still on " + h.Name,
			Detail: "The weekly alarm test adds a switched-off account that nobody can sign in with, and removes it a few minutes later. Removing " + a + " failed. It cannot be used to sign in, and the next test tries again to remove it; until then it is one more account on the computer.",
			Recommendation: "Leave it to the next test, which runs within a day, or remove it yourself: " + removeAccount(s.Platform, a) +
				". whitehat removes only an account whose description says it is the alarm test's.",
			Evidence:  []string{ev},
			Substance: []string{"the alarm test's account " + a + " is still there"},
		})
		fail = append(fail, "account "+a+" left")
	}
	note := "on " + when + ": "
	if len(pass) > 0 {
		note += strings.Join(pass, ", ") + " passed"
	}
	if len(fail) > 0 {
		note += "; " + strings.Join(fail, ", ")
	}
	if len(other) > 0 {
		note += "; " + strings.Join(other, "; ")
	}
	status := "pass"
	if len(fail) > 0 {
		status = "fail"
	}
	r.check(h.Name, name, status, strings.TrimPrefix(note, "; "))
}

// alarmFinding is the finding for one part of the test that failed, or for
// phone messages that are not switched on.
func alarmFinding(h charter.Host, s *snapshot.Snapshot, p alarmtest.Part, when string) Finding {
	f := Finding{Host: h.Name, Category: "alarm-test", Skill: "incident-response"}
	again := " The test runs again within a day, and this finding goes when a test passes."
	switch {
	case p.Name == alarmtest.Antivirus:
		f.Key, f.Severity = "alarmtest/"+h.Name+"/antivirus", bump("high", h.Criticality, "critical")
		f.Title = "The antivirus on " + h.Name + " did not catch whitehat's test file"
		f.Detail = "On " + when + " whitehat's weekly alarm test left the antivirus test file, a harmless file nearly every antivirus is built to catch, in whitehat's own folder: " + p.Why + ". Malware written to the disk would likely not be caught either." + again
		f.Recommendation = "Open Windows Security on " + h.Name + ", Virus & threat protection, and turn on Real-time protection and Tamper Protection. If another antivirus is installed, open it and check that its real-time protection is on."
		f.Substance = []string{"the antivirus did not catch the test file"}
		if others := othersOn(s); s.Platform == "windows" && len(others) > 0 {
			// Another antivirus is the one on: Defender's switch is not its.
			names := strings.Join(others, " and ")
			f.Title = names + " on " + h.Name + " did not catch whitehat's test file"
			f.Recommendation = "On " + h.Name + ", " + antivirus.Advice(others[0]) + ". If its protection is on and up to date, ask its maker whether it reports the standard antivirus test file: a few leave it alone by choice."
		} else if s.Platform == "windows" {
			f.Fixes = []Fix{{"control", "defender-realtime"}}
		}
	case p.Name == alarmtest.Watch:
		f.Key, f.Severity = "alarmtest/"+h.Name+"/watch", bump("high", h.Criticality, "critical")
		f.Title = "whitehat's live watch on " + h.Name + " did not notice a new account"
		f.Detail = "On " + when + " whitehat's weekly alarm test checked that the live watch notices a new account as it appears: " + p.Why + ". An attacker who adds an account would not be noticed until the next round. whitehat starts a stopped live watch again by itself every hour." + again
		f.Recommendation = "On " + h.Name + ", press \"Start with this computer\" on whitehat's page (Windows asks once), or run: whitehat tasks -register. It sets up the live watch to start when the computer is switched on."
		f.Substance = []string{"the live watch did not notice the test's account"}
	case p.Name == alarmtest.Phone && p.Result == alarmtest.Failed:
		f.Key, f.Severity = "alarmtest/"+h.Name+"/phone", "high"
		f.Title = "whitehat's test message from " + h.Name + " did not reach the phone service"
		f.Detail = "On " + when + " whitehat's weekly alarm test sent a message with a test code to the phone address in its settings: " + p.Why + ". A message about an attack would not get there either." + again
		f.Recommendation = "On whitehat's page on " + h.Name + ", open Settings, Phone messages, check the address and press the button that sends a test message. Then check that the ntfy app on your phone subscribes to that address."
		f.Substance = []string{"the test message did not reach the phone service"}
	case p.Name == alarmtest.Phone:
		f.Key, f.Severity = "alarmtest/"+h.Name+"/phone-off", "low"
		f.Title = "Nobody would be told on the phone of an attack on " + h.Name
		f.Detail = "whitehat's weekly alarm test could not try a phone message: " + p.Why + ". whitehat finds an attack as it happens, and then only its page and its log say so."
		f.Recommendation = "On whitehat's page on " + h.Name + ", open Settings, Phone messages, and set it up with the free ntfy app: the page shows a code to scan with the phone. Then switch phone messages to urgent."
		f.Substance = []string{"phone messages are not switched on"}
	}
	return f
}

// removeAccount is the command that removes an account the test left.
func removeAccount(platform, a string) string {
	switch platform {
	case "windows":
		return "in a PowerShell window opened as administrator, Remove-LocalUser -Name " + a
	case "darwin":
		return "sudo dscl . -delete /Users/" + a
	}
	return "sudo userdel " + a
}

// alarmDrops are the days (UTC, 2006-01-02) on which the alarm test left the
// antivirus test file on a host, as its last test recorded them.
func alarmDrops(s *snapshot.Snapshot) map[string]int {
	rec, ok := alarmtest.FromRows(s.Rows(alarmtest.Table))
	if !ok {
		return nil
	}
	days := map[string]int{}
	for _, d := range rec.Dropped {
		days[d.UTC().Format("2006-01-02")]++
	}
	return days
}

// onlyAlarmTest says whether Defender's detections can all be the alarm
// test's: the first and the last fall on days the test left its file, there
// are at most two for each time it did between them (Defender may log one
// file twice), Defender acted on them, and no action failed. Defender's log
// is read as counts and first and last dates, so a detection of something
// else on a test day is taken for the test too; on any other day it is not.
func onlyAlarmTest(drops map[string]int, n, acted, failed int, first, last string) bool {
	if len(drops) == 0 || n == 0 || failed > 0 || acted == 0 || drops[first] == 0 || drops[last] == 0 {
		return false
	}
	k := 0
	for d, c := range drops {
		if d >= first && d <= last {
			k += c
		}
	}
	return n <= 2*k
}

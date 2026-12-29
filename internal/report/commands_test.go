package report

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/snapshot"
)

func TestCommands(t *testing.T) {
	const first, next = `<span class="easy">a command (Developer mode shows it)</span>`, `<span class="easy">another command</span>`
	code := func(s string) string { return `<code class="tech">` + s + `</code>` }
	for in, want := range map[string]string{
		"Switch it on.": "Switch it on.",
		// Commands between backticks, and what is only named between them.
		"Run `whitehat decoy remove` and `whitehat decoy plant` on pc.":           "Run " + code("whitehat decoy remove") + first + " and " + code("whitehat decoy plant") + next + " on pc.",
		"Set `PasswordAuthentication no` in `C:\\ProgramData\\ssh\\sshd_config`.": "Set `PasswordAuthentication no` in `C:\\ProgramData\\ssh\\sshd_config`.",
		"Check with `sudo ufw status`, then `Restart-Service sshd` (`-anchor`).":  "Check with " + code("sudo ufw status") + first + ", then " + code("Restart-Service sshd") + next + " (" + code("-anchor") + next + ").",
		"The service `sshd` and the word `none`.":                                 "The service `sshd` and the word `none`.",
		// Written out in a sentence.
		"Press the button, or run: whitehat tasks -register. Then wait.":         "Press the button, or run: " + code("whitehat tasks -register") + first + ". Then wait.",
		"To read it again now: whitehat recheck -env C:\\Users\\a\\wh -host far": "To read it again now: " + code("whitehat recheck -env C:\\Users\\a\\wh -host far") + first,
		`press "Confirm my answers", or run "whitehat decisions -confirm". Then`: "press &#34;Confirm my answers&#34;, or run " + code("whitehat decisions -confirm") + first + ". Then",
		"Start it with a model:\n    whitehat ui -env <folder> -model <name>":    "Start it with a model:\n    " + code("whitehat ui -env &lt;folder&gt; -model &lt;name&gt;") + first,
		"or run: sudo whitehat tasks -register":                                  "or run: " + code("sudo whitehat tasks -register") + first,
		// A command the person must type is shown in full in both views, also
		// where the program's folder reads like a command.
		"sudo: a terminal is required to read the password. Run this yourself in a terminal: sudo /Users/pat/whitehat-0.3.82-darwin-arm64/whitehat recheck -env '/Users/pat/my env' -data /Users/pat/wh/data.": "sudo: a terminal is required to read the password. Run this yourself in a terminal: <code>sudo /Users/pat/whitehat-0.3.82-darwin-arm64/whitehat recheck -env &#39;/Users/pat/my env&#39; -data /Users/pat/wh/data</code>.",
		"There is no sudo here. Become root (su -) and run: /opt/whitehat/whitehat fix -env /home/pat/wh -yes\nThen run: whitehat tasks":                                                                       "There is no sudo here. Become root (su -) and run: <code>/opt/whitehat/whitehat fix -env /home/pat/wh -yes</code>\nThen run: " + code("whitehat tasks") + first,
		// whitehat doing something is not a command.
		"whitehat reports a new one. whitehat fix is not a thing whitehat can watch here.": "whitehat reports a new one. whitehat fix is not a thing whitehat can watch here.",
		"fixed by whitehat alone, and whitehat checks nothing on them":                     "fixed by whitehat alone, and whitehat checks nothing on them",
		// A scheduled task is named, not hidden, also where its name reads
		// like a command.
		`"whitehat agent round" ended with an error`:         "&#34;whitehat agent round&#34; ended with an error",
		`"whitehat pool sync" ended with an error`:           "&#34;whitehat pool sync&#34; ended with an error",
		`run "whitehat pool sync -git" once`:                 "run " + code("whitehat pool sync -git") + first + " once",
		`run: whitehat feeds update -data "C:\Users\Jo S\d"`: "run: " + code("whitehat feeds update -data &#34;C:\\Users\\Jo S\\d&#34;") + first,
		// Nothing of the text arrives as markup, in a command or beside one.
		"<b>x</b> `whitehat fix <script>alert(1)</script>` & more": "&lt;b&gt;x&lt;/b&gt; " + code("whitehat fix &lt;script&gt;alert(1)&lt;/script&gt;") + first + " &amp; more",
	} {
		if got := string(Commands(in)); got != want {
			t.Errorf("Commands(%q)\n got %s\nwant %s", in, got, want)
		}
	}
}

// plainView is what the plain view of a page shows: the page without its
// style sheet and without every element that only developer mode shows
// (class "tech"). It also returns the names of the elements left.
func plainView(t *testing.T, page string) (text string, elements map[string]int) {
	t.Helper()
	tag := regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)((?:"[^"]*"|[^>"])*)>`)
	class := regexp.MustCompile(`\sclass="([^"]*)"`)
	void := map[string]bool{"meta": true, "input": true, "br": true, "hr": true, "img": true, "link": true}
	type open struct {
		name   string
		hidden bool
	}
	var stack []open
	hidden := func() bool { return len(stack) > 0 && stack[len(stack)-1].hidden }
	var b strings.Builder
	elements = map[string]int{}
	at := 0
	for _, m := range tag.FindAllStringSubmatchIndex(page, -1) {
		if !hidden() {
			b.WriteString(page[at:m[0]])
		}
		at = m[1]
		name, attrs := strings.ToLower(page[m[4]:m[5]]), page[m[6]:m[7]]
		if page[m[2]:m[3]] == "/" {
			if len(stack) == 0 || stack[len(stack)-1].name != name {
				t.Fatalf("</%s> closes nothing that is open, near %q", name, page[max(0, m[0]-80):m[0]])
			}
			stack = stack[:len(stack)-1]
			continue
		}
		hide := hidden() || name == "style"
		if c := class.FindStringSubmatch(attrs); c != nil {
			for _, w := range strings.Fields(c[1]) {
				hide = hide || w == "tech"
			}
		}
		if !hide {
			elements[name]++
		}
		if void[name] || strings.HasSuffix(attrs, "/") {
			continue
		}
		stack = append(stack, open{name, hide})
	}
	if len(stack) != 0 {
		t.Fatalf("%d elements are not closed, the last one <%s>", len(stack), stack[len(stack)-1].name)
	}
	return b.String() + page[at:], elements
}

// The plain view shows no terminal command: not in the page's own words, and
// not in a text that came from a finding, where the advice often names one.
// The command is still in the page, for developer mode.
func TestPlainViewShowsNoCommand(t *testing.T) {
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| far | windows | high | me@far.example |\n| pc | linux | high | |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n"), 0o640)
	at := now.Add(-4*24*time.Hour - time.Hour)
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "far", CollectedAt: at, Platform: "windows", Tables: map[string]snapshot.Table{}}
	if err := s.Save(filepath.Join(env, "inventory", "far-"+at.Format("20060102T150405Z")+".json")); err != nil {
		t.Fatal(err)
	}
	// The advice is in the words internal/assess uses.
	expected := assess.Finding{Key: "kernel/far/secureboot", Host: "far", Severity: "medium", Title: "Secure Boot is off on far", Detail: "It is off. `Confirm-SecureBootUEFI` says so."}
	fs := []assess.Finding{
		{Key: "tasks/far/missing", Host: "far", Severity: "high", Title: "The background tasks are missing", Detail: "They do not run.",
			Recommendation: "On far, press \"Start with this computer\" on whitehat's page (Windows asks once), or run: whitehat tasks -register. Then read far again."},
		{Key: "decoy/far/changed", Host: "far", Severity: "critical", Title: "A decoy file was changed", Detail: "A program could have `whitehat decoy remove` delete a file of its choosing.",
			Recommendation: "If you edited, moved or deleted the file yourself, run `whitehat decoy remove` and `whitehat decoy plant` on far to start again. " + strings.Repeat("If you did not, treat it as a sign of an attack. ", 12)},
		{Key: "firewall/pc/off", Host: "pc", Severity: "medium", Title: "No firewall on pc", Detail: "Nothing filters what reaches pc.",
			Recommendation: "Check with `sudo nft list ruleset` and `sudo ufw status`. To turn on a simple firewall: `sudo apt install ufw`, `sudo ufw default deny incoming`, `sudo ufw enable`. Set `PasswordAuthentication no` too, then `Restart-Service sshd`."},
		{Key: "evidence/far/chain", Host: "far", Severity: "low", Title: "The record of the tripwires differs", Detail: "The copy differs.",
			Recommendation: "On far, run `whitehat evidence -env <folder>` and compare with the anchors (`-anchor`)."},
		expected,
	}
	saveFindings(t, env, now.Add(-time.Hour), fs...)
	if _, err := decide.Add(env, decide.Decision{Key: expected.Key, Host: expected.Host, Title: expected.Title, Detail: expected.Detail, Severity: expected.Severity, Verdict: "expected",
		Substance: decide.Substance(expected.Substance, expected.Title, expected.Detail)}, now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// What a terminal command looks like, in whatever text it stands.
	command := regexp.MustCompile("whitehat [a-z-]+ -|whitehat (decoy|tasks|recheck|evidence|decisions|ui|case|assess|collect|agent|fix|remediate)\\b|\\bsudo |\\bufw\\b|\\bnft\\b|\\bapt\\b|Restart-Service|Confirm-SecureBootUEFI|-anchor|-register|-env\\b|`[a-z]")
	live := &Live{CanFix: true, Actions: []Action{{ID: "doctor", Label: "Run doctor", Hint: "Shows what is missing. The same as: whitehat doctor -env <folder>"}},
		Result: &ActionResult{Title: "Briefing", Output: "A briefing needs a local model.\n\nStart it with a model:\n    whitehat ui -env <folder> -model <name>"}}
	for name, l := range map[string]*Live{"the file": nil, "the live page": live} {
		raw, err := DashboardHTML(env, now, l)
		if err != nil {
			t.Fatal(err)
		}
		page := string(raw)
		// Every command is in the page, marked for developer mode.
		for _, want := range []string{`<code class="tech">whitehat tasks -register</code>`, `<code class="tech">whitehat decoy plant</code>`, `<code class="tech">sudo ufw enable</code>`,
			`<code class="tech">Restart-Service sshd</code>`, `<code class="tech">whitehat evidence -env &lt;folder&gt;</code>`, `<code class="tech">-anchor</code>`,
			"<code class=\"tech\">whitehat recheck -env ", "`PasswordAuthentication no`", `press &#34;Start with this computer&#34; on whitehat&#39;s page`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s lacks %s", name, want)
			}
		}
		if !command.MatchString(page) {
			t.Fatalf("%s: the test's own pattern finds no command in the whole page", name)
		}
		text, elements := plainView(t, page)
		for _, m := range command.FindAllStringIndex(text, -1) {
			t.Errorf("%s shows a command in the plain view: %q", name, text[max(0, m[0]-70):min(len(text), m[1]+40)])
		}
		if elements["code"] != 0 || l == nil && elements["pre"] != 0 {
			t.Errorf("%s: %d code and %d pre elements show in the plain view", name, elements["code"], elements["pre"])
		}
		// In place of each command the plain view says where it is.
		if !strings.Contains(text, "or run: a command (Developer mode shows it). Then read far again.") || !strings.Contains(text, "another command on far to start again") {
			t.Errorf("%s: the plain view does not say where the commands are", name)
		}
		if l == nil {
			// The file switches views with its tick box and the style sheet alone.
			for _, want := range []string{`<body class="static">`, `<input type="checkbox" id="devsw">`, `body.static:not(:has(#devsw:checked)) .tech,body.static:has(#devsw:checked) .easy{display:none!important}`,
				"To open it again, open whitehat&rsquo;s page on the computer it runs on"} {
				if !strings.Contains(page, want) {
					t.Errorf("the file lacks %s", want)
				}
			}
			if strings.Contains(page, "<script") {
				t.Error("the file has a script")
			}
		}
	}
}

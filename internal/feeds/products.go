package feeds

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Installed programs and the public CVE records.
//
// CISA's Vulnrichment archive (ssvc.go) is every public CVE record, and a
// record says which product it is about and which versions. whitehat already
// downloads that archive, so no other source is needed to ask: is the 7-Zip,
// the browser or the Java installed here a version a record names?
//
// Two things make that question hard, and both are answered on the careful
// side:
//
//   - Names. A record says "RARLAB WinRAR"; Windows says "WinRAR 7.01
//     (64-bit)". Guessing which record means which program would raise
//     findings about the wrong program. So whitehat checks only the programs
//     in the list below, each with the exact names records use for it and the
//     name Windows shows. A program not in the list is not checked, and the
//     report says so.
//   - Versions. Records write them in several ways. Only the ways below are
//     read; an entry written another way is left out, never guessed.
//
// Microsoft Office is not in the list: Microsoft's records give a web address
// where the fixed version should be, so there is nothing to compare with.

// productCatalog is raised whenever Catalog or the reading of versions
// changes, so the index is made again from the archive already downloaded.
const productCatalog = 5

const productIndex = "ssvc/products.jsonl"

// Product is one program whitehat can look up.
type Product struct {
	ID, Name string
	// Names are the vendor and product a CVE record gives, in lower case with
	// "_" read as a space.
	Names [][2]string
	// Installed matches the name in the list of installed programs. With
	// FromName its first group is the version; otherwise the list's own
	// version column is used.
	Installed *regexp.Regexp
	FromName  bool
	// Java: records name the last affected release of each line (17.0.12,
	// 8u421); every earlier release of that line is affected too.
	Java bool
	// LastOfLine: the maker's records name the last affected release of each
	// line as a bare version, and every earlier release of that line is
	// affected too (Oracle VirtualBox since April 2025: "The supported version
	// that is affected is 7.2.6", fixed in 7.2.8).
	LastOfLine bool
	// Line says how the maker keeps older releases alive, which decides how
	// "before 22.14.1" and "before 24.22.3" in one record are read and which
	// fixed version is the one to advise:
	//   0: lines are the first two numbers (Python 3.12.x and 3.13.x);
	//   1: lines are the first number (Node.js 22.x and 24.x);
	//  -1: there are no lines, only the newest release is kept up (7-Zip).
	Line int
	// LastAffected: the maker's records name the last affected release of
	// each line as "24.22.0 up to and including 24.22.0", and every earlier
	// release of that line is affected too (Node.js since 2026: "This
	// vulnerability affects all supported release lines").
	LastAffected bool
	// NotHere lists records about this program whose own words, or the
	// maker's words about the same part in another of its records, limit them
	// to another operating system, with those words. whitehat compares only
	// programs installed on Windows, so these records are left out. Such a
	// record names no platform in a form that can be read, so this is a
	// stated list, never a guess from the text.
	NotHere map[string]string
	// InstallerUntil gives, per line of releases, the last release the maker
	// published a public Windows installer of. A fix after it exists only as
	// source code, or only for paying customers, so no update of that line
	// can bring it: the advice is a newer line. Kept by hand with the catalog.
	InstallerUntil map[string]string
	// Ended gives, per line of releases (the first number), the last release
	// of a line its maker no longer updates, from EndedSource. The maker's
	// records name only the lines it still updates (Oracle's name 24.0.1, never
	// 24.0.2), so no record will name a release of an ended line again, and an
	// install of one is a finding by itself. A release later than the one
	// given is another maker's build, whose support is not known here, and is
	// judged by the records alone. Kept by hand with the catalog.
	Ended       map[string]string
	EndedSource string
	// Maker names who the stated tables (Ended, InstallerUntil) speak of, when
	// builds of other makers are read as the same program: "Oracle published
	// no update of the 13 line after 13.0.2" is true of an Azul build too.
	Maker string
	// Rolling: from this first number on, the maker also publishes a release
	// every month, of which only the newest is kept up (Thunderbird since
	// 129, beside its ESR lines 128, 140 and 153). The monthly releases are
	// numbered N.0 and N.0.x, the ESR lines N.x.y, so the version says which
	// it is, with one exception: the first builds of an ESR line, N.0 and
	// N.0.x, are numbered like a monthly release. Below Rolling there were no
	// monthly releases, so 128.0.1 is ESR; from an ESR branch point on (140,
	// 153) N.0.x may be either, and is judged as a monthly release. All
	// monthly releases are one line: "Thunderbird < 132" beside "Thunderbird
	// < 128.4" is the fix of 131.0.1.
	Rolling int
	// Parts, when set, is how many numbers of the installed version name the
	// release; the rest is the maker's build of it. LibreOffice 26.2.7.2 is
	// release 26.2.7 built from its second release candidate, and records name
	// releases ("up to and including 26.2.7").
	Parts int
	// OpenJDK8 pairs each Java 8 release Oracle's records name with the
	// release of the same update that builds of OpenJDK (Temurin,
	// AdoptOpenJDK, Corretto, Zulu) give it: they number each update one
	// above Oracle, so Oracle's 8u441 is OpenJDK's 8u442 (January 2025).
	// Kept by hand from the release lists, a pair added with each quarter's
	// update. A release not listed (Oracle's 8u333, of which OpenJDK made no
	// build) is compared as it is.
	OpenJDK8 map[string]string
	// OpenJDK8Patch gives the builds of OpenJDK 8 made out of turn to undo a
	// regression of the quarter's update, with that update: 8u265 is 8u262
	// with one fix and none of the next quarter's, so the records naming
	// 8u262's pair name it too. Kept by hand from the release lists.
	OpenJDK8Patch map[string]string
	// OpenJDK is set by InstalledProduct on a row of Java that is a build of
	// OpenJDK, not Oracle's own "Java 8 Update 441".
	OpenJDK bool
	// Stated lists records whose entries name no product and no version
	// (vendor and product "n/a"), with the ranges their own description
	// states, quoted beside each. Used only when nothing else in the record
	// says anything readable about this program. A stated list kept by hand,
	// like NotHere.
	Stated map[string][]Range
}

// Catalog is the list. Keep it to programs whose records give versions that
// can be compared, and whose installed name cannot be mistaken.
var Catalog = []Product{
	{ID: "7-zip", Line: -1, Name: "7-Zip", Names: [][2]string{{"7-zip", "7-zip"}, {"7-zip", "7zip"}, {"ipavlov", "7-zip"}, {"mcmilk", "7-zip"}}, Installed: regexp.MustCompile(`^7-Zip \d`)},
	{ID: "chrome", Line: -1, Name: "Google Chrome", Names: [][2]string{{"google", "chrome"}}, Installed: regexp.MustCompile(`^Google Chrome$`)},
	{ID: "firefox", Line: -1, Name: "Mozilla Firefox", Names: [][2]string{{"mozilla", "firefox"}}, Installed: regexp.MustCompile(`^Mozilla Firefox( \(|$)`), NotHere: mozillaNotHere},
	{ID: "firefox-esr", Line: 1, Name: "Mozilla Firefox ESR", Names: [][2]string{{"mozilla", "firefox esr"}}, Installed: regexp.MustCompile(`^Mozilla Firefox ESR( \(|$)`), NotHere: mozillaNotHere},
	{ID: "thunderbird", Line: 1, Rolling: 129, Name: "Mozilla Thunderbird", Names: [][2]string{{"mozilla", "thunderbird"}}, Installed: regexp.MustCompile(`^Mozilla Thunderbird( \(|$)`), NotHere: mozillaNotHere},
	{ID: "vlc", Line: -1, Name: "VLC media player", Names: [][2]string{{"videolan", "vlc media player"}, {"videolan", "vlc"}}, Installed: regexp.MustCompile(`^VLC media player( |$)`)},
	{ID: "winrar", Line: -1, Name: "WinRAR", Names: [][2]string{{"rarlab", "winrar"}, {"win.rar gmbh", "winrar"}}, Installed: regexp.MustCompile(`^WinRAR \d`),
		NotHere: map[string]string{"CVE-2024-33899": `Linux and UNIX only: "on Linux and UNIX platforms" (CVE-2024-36052 is the Windows one)`}},
	{ID: "notepad++", Line: -1, Name: "Notepad++", Names: [][2]string{{"notepad-plus-plus", "notepad-plus-plus"}, {"notepad++", "notepad++"}, {"notepad++ project", "notepad++"}}, Installed: regexp.MustCompile(`^Notepad\+\+( |$)`)},
	{ID: "putty", Line: -1, Name: "PuTTY", Names: [][2]string{{"putty", "putty"}}, Installed: regexp.MustCompile(`^PuTTY release `)},
	{ID: "wireshark", Name: "Wireshark", Names: [][2]string{{"wireshark foundation", "wireshark"}, {"wireshark", "wireshark"}}, Installed: regexp.MustCompile(`^Wireshark \d`)},
	{ID: "virtualbox", LastOfLine: true, Name: "Oracle VirtualBox", Names: [][2]string{{"oracle corporation", "vm virtualbox"}, {"oracle corporation", "oracle vm virtualbox"}, {"oracle", "vm virtualbox"}}, Installed: regexp.MustCompile(`^Oracle (VM )?VirtualBox \d`),
		NotHere: map[string]string{
			"CVE-2020-14711": `macOS hosts only: "The CVE-2020-14711 is applicable to macOS host only"`,
			"CVE-2021-2443":  `Solaris and Linux only: "This vulnerability applies to Solaris x86 and Linux systems only"`,
			"CVE-2021-35538": `not Windows: "This vulnerability does not apply to Windows systems"`,
			"CVE-2024-21103": `Linux hosts only: "This vulnerability applies to Linux hosts only"`,
			"CVE-2024-21116": `Linux hosts only: "This vulnerability applies to Linux hosts only"`,
			"CVE-2024-21161": `Linux hosts only: "This vulnerability applies to Linux hosts only"`,
		}},
	{ID: "docker-desktop", Line: -1, Name: "Docker Desktop", Names: [][2]string{{"docker", "docker desktop"}, {"docker inc.", "docker desktop"}}, Installed: regexp.MustCompile(`^Docker Desktop$`)},
	{ID: "vscode", Line: -1, Name: "Visual Studio Code", Names: [][2]string{{"microsoft", "visual studio code"}}, Installed: regexp.MustCompile(`^Microsoft Visual Studio Code( \(|$)`)},
	{ID: "python", Name: "Python", Names: [][2]string{{"python software foundation", "cpython"}}, Installed: regexp.MustCompile(`^Python (\d+\.\d+\.\d+) \((\d+-bit|ARM64)\)$`), FromName: true,
		// python.org's own download folders: the next release of each line
		// has no Windows installer (3.12.11, 3.13.18 and so on).
		InstallerUntil: map[string]string{"3.8": "3.8.10", "3.9": "3.9.13", "3.10": "3.10.11", "3.11": "3.11.9", "3.12": "3.12.10", "3.13": "3.13.17"}},
	{ID: "node.js", Line: 1, LastAffected: true, Name: "Node.js", Names: [][2]string{{"the node.js project", "node.js"}, {"nodejs", "node"}, {"nodejs", "node.js"}}, Installed: regexp.MustCompile(`^Node\.js$`)},
	// Git for Windows' own records (vendor git-for-windows) and those of
	// Gitk and Git GUI, which ship inside it (vendor j6t), number releases as
	// Git does. Before 2.33 (July 2021) the installer kept Inno Setup's own
	// name for itself: "Git version 2.32.0.2", and msysgit, before 2.0, named
	// every release a preview: "Git version 1.9.5-preview20150319".
	{ID: "git", Name: "Git", Names: [][2]string{{"git", "git"}, {"git-for-windows", "git"}, {"j6t", "gitk"}, {"j6t", "git-gui"}}, Installed: regexp.MustCompile(`^Git( version \d+(\.\d+)*(-preview\d{8})?)?$`)},
	// The program's own name carries its whole version ("LibreOffice
	// 26.8.2.2"). The Help Pack ("LibreOffice 26.2 Help Pack (German)") and the
	// SDK ("LibreOffice 25.2.3.1 SDK") are separate installs with versions of
	// their own; they are not the office program and are not updated with it.
	{ID: "libreoffice", Parts: 3, Name: "LibreOffice", Names: [][2]string{{"the document foundation", "libreoffice"}}, Installed: regexp.MustCompile(`^LibreOffice \d[\d.]*$`),
		// LibreOffice plays media with GStreamer only on Linux and other Unix
		// systems; on Windows it uses its own player.
		NotHere: map[string]string{
			"CVE-2023-6185":   `GStreamer, which LibreOffice uses on Linux: "on Linux it plays them with GStreamer" (the maker, CVE-2026-63269)`,
			"CVE-2026-63269":  `Linux only: "on Linux it plays them with GStreamer"`,
			"CVE-2026-104933": `Linux only: "Where it plays media with GStreamer, as on Linux"`,
			"CVE-2026-100101": `Linux and Unix only: "On Linux and other Unix-like systems"`,
		}},
	{ID: "tailscale", Line: -1, Name: "Tailscale", Names: [][2]string{{"tailscale", "tailscale"}}, Installed: regexp.MustCompile(`^Tailscale$`),
		NotHere: map[string]string{"CVE-2023-28436": `FreeBSD only: "the destination node was a FreeBSD device with Tailscale SSH enabled"`}},
	{ID: "java", Name: "Java", Java: true,
		// Records CISA lists as used in attacks whose entries name nothing.
		// Java 5.0 and 1.4.2 are left out: no installed Java is read as those.
		Stated: map[string][]Range{
			"CVE-2010-0840": {{Eq: "6.0.18"}},                                  // "Oracle Java SE and Java for Business 6 Update 18"
			"CVE-2011-3544": {{Eq: "7.0.0"}, {Eq: "6.0.27"}},                   // "Oracle Java SE JDK and JRE 7 and 6 Update 27 and earlier"
			"CVE-2012-0507": {{Eq: "7.0.2"}, {Eq: "6.0.30"}},                   // "Oracle Java SE 7 Update 2 and earlier, 6 Update 30 and earlier"
			"CVE-2012-1723": {{Eq: "7.0.4"}, {Eq: "6.0.32"}},                   // "Oracle Java SE 7 update 4 and earlier, 6 update 32 and earlier"
			"CVE-2012-4681": {{Eq: "7.0.6"}},                                   // "Oracle Java SE 7 Update 6 and earlier"
			"CVE-2012-5076": {{Eq: "7.0.7"}},                                   // "Oracle Java SE 7 Update 7 and earlier"
			"CVE-2013-0422": {{Eq: "7.0.10"}},                                  // "Oracle Java 7 before Update 11"
			"CVE-2013-0431": {{Eq: "7.0.11"}},                                  // "Oracle Java SE 7 through Update 11"
			"CVE-2013-2423": {{Eq: "7.0.17"}},                                  // "Oracle Java SE 7 Update 17 and earlier"
			"CVE-2013-2465": {{Eq: "7.0.21"}, {Eq: "6.0.45"}},                  // "Oracle Java SE 7 Update 21 and earlier, 6 Update 45 and earlier"
			"CVE-2015-2590": {{Eq: "6.0.95"}, {Eq: "7.0.80"}, {Eq: "8.0.45"}},  // "Oracle Java SE 6u95, 7u80, and 8u45"
			"CVE-2015-4902": {{Eq: "6.0.101"}, {Eq: "7.0.85"}, {Eq: "8.0.60"}}, // "Oracle Java SE 6u101, 7u85, and 8u60"
			"CVE-2016-3427": {{Eq: "6.0.113"}, {Eq: "7.0.99"}, {Eq: "8.0.77"}}, // "Oracle Java SE 6u113, 7u99, and 8u77"
		},
		// Oracle's last public releases of Java 6 and 7; its later updates of
		// them are for paying customers only.
		InstallerUntil: map[string]string{"6.0": "6.0.45", "7.0": "7.0.80"},
		// The lines between the long-term ones, each updated for six months.
		// 18.0.2.1 (August 2022) and 26.0.2.1 (August 2026) were Oracle's own
		// releases out of turn; the records of October 2026 name 25.0.5 and
		// 27.0.1 and nothing of 26.
		Ended: map[string]string{"9": "9.0.4", "10": "10.0.2", "12": "12.0.2", "13": "13.0.2", "14": "14.0.2", "15": "15.0.2", "16": "16.0.2",
			"18": "18.0.2.1", "19": "19.0.2", "20": "20.0.2", "22": "22.0.2", "23": "23.0.2", "24": "24.0.2", "26": "26.0.2.1"},
		EndedSource: "https://www.oracle.com/java/technologies/java-se-support-roadmap.html",
		Maker:       "Oracle",
		// July 2020, November 2020 and August 2022.
		OpenJDK8Patch: map[string]string{"8.0.265": "8.0.262", "8.0.275": "8.0.272", "8.0.345": "8.0.342"},
		OpenJDK8: map[string]string{
			"8.0.221": "8.0.222", "8.0.231": "8.0.232", "8.0.241": "8.0.242", "8.0.251": "8.0.252",
			"8.0.261": "8.0.262", "8.0.271": "8.0.272", "8.0.281": "8.0.282", "8.0.291": "8.0.292", "8.0.301": "8.0.302", "8.0.311": "8.0.312",
			"8.0.321": "8.0.322", "8.0.341": "8.0.342", "8.0.351": "8.0.352", "8.0.361": "8.0.362", "8.0.371": "8.0.372",
			"8.0.381": "8.0.382", "8.0.391": "8.0.392", "8.0.401": "8.0.402", "8.0.411": "8.0.412", "8.0.421": "8.0.422",
			"8.0.431": "8.0.432", "8.0.441": "8.0.442", "8.0.451": "8.0.452", "8.0.461": "8.0.462", "8.0.471": "8.0.472",
			"8.0.481": "8.0.482", "8.0.491": "8.0.492", "8.0.501": "8.0.502", "8.0.503": "8.0.504", "8.0.511": "8.0.512",
		},
		Names: [][2]string{{"oracle corporation", "oracle java se"}, {"oracle corporation", "java se jdk and jre"}, {"oracle corporation", "java se"}, {"oracle", "java se"}, {"oracle", "jdk"},
			// Oracle's records of 2017 to 2020, one list per product (javaReleases).
			{"oracle corporation", "java"},
			// One entry for three products; its versions carry their product
			// ("Oracle Java SE:26.0.2"), and only those labeled Java SE are read.
			{"oracle corporation", "oracle java se, oracle graalvm for jdk, oracle graalvm enterprise edition"}},
		// Oracle's own JRE 9 and 10, its last standalone ones, name themselves
		// "Java 9.0.4 (64-bit)".
		Installed: regexp.MustCompile(`(?i)OpenJDK|Temurin|\bZulu\b|Corretto|^Java(\(TM\))? (\d+ Update \d+|(9|10)\.\d+\.\d+ \(|SE (Development Kit|Runtime Environment) \d)`)},
}

// mozillaNotHere: records about Firefox, Firefox ESR and Thunderbird whose own
// words put the flaw on another system than Windows only. Mozilla files such
// records under the desktop programs with no platform named. One list serves
// the three programs: a record is left out only for the programs it names,
// and a flaw on another system only is on another system for each of them.
var mozillaNotHere = map[string]string{
	"CVE-2025-0244":   `Android only: "This issue only affected Android operating systems"`,
	"CVE-2025-0246":   `Android only: "This issue only affected Android operating systems"`,
	"CVE-2025-1939":   `Android only: "Android apps can load web pages using the Custom Tabs feature"`,
	"CVE-2025-1940":   `Android only: "This issue only affects Android versions of Firefox"`,
	"CVE-2025-4082":   `macOS only: "This bug only affects Thunderbird for macOS"`,
	"CVE-2025-4086":   `Android only: "This bug only affects Thunderbird for Android"`,
	"CVE-2025-4090":   `Android only: "A vulnerability existed in Thunderbird for Android"`,
	"CVE-2025-6426":   `macOS only: "This bug only affects Firefox for macOS"`,
	"CVE-2025-6428":   `Android only: "This bug only affects Firefox for Android"`,
	"CVE-2025-6431":   `Android only: "This bug only affects Firefox for Android"`,
	"CVE-2025-8042":   `Android only: "Firefox for Android allowed a sandboxed iframe"`,
	"CVE-2025-8364":   `Android only: "This issue only affected Android operating systems"`,
	"CVE-2025-11716":  `Android only: "(Android only)"`,
	"CVE-2025-11717":  `Android only: "When switching between Android apps using the card carousel"`,
	"CVE-2025-11718":  `Android only: "When the address bar was hidden due to scrolling on Android"`,
	"CVE-2025-11720":  `Android only: "The Firefox and Firefox Focus UI for the Android custom tab feature"`,
	"CVE-2026-130020": `Android only: "in the Graphics: CanvasWebGL component on Android"`,
	// Records before 2025, most with Mozilla's own note.
	"CVE-2021-4128":  `macOS only: "This bug only affects Firefox on MacOS. Other operating systems are unaffected."`,
	"CVE-2021-4221":  `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-22749": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-22758": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-22762": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-26386": `macOS and Linux only: "This bug only affects Firefox for macOS and Linux. Other operating systems are unaffected."`,
	"CVE-2022-29910": `Android only: "This issue only affected Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-3155":  `macOS only: "When saving or opening an email attachment on macOS, Thunderbird did not set attribute com.apple.quarantine"`,
	"CVE-2022-34469": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-34479": `Linux only: "This bug only affects Thunderbird for Linux. Other operating systems are unaffected."`,
	"CVE-2022-36317": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-38474": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2022-40961": `Android only: "This issue only affects Firefox for Android. Other operating systems are not affected."`,
	"CVE-2022-45412": `not Windows: "This bug only affects Thunderbird on Unix-based operated systems (Android, Linux, MacOS). Windows is unaffected."`,
	"CVE-2022-45413": `Android only: "This issue only affects Firefox for Android. Other operating systems are not affected."`,
	"CVE-2022-46872": `Linux only: "This bug only affects Thunderbird for Linux. Other operating systems are unaffected."`,
	"CVE-2022-46875": `macOS only: "This issue only affected Mac OS operating systems. Other operating systems are unaffected."`,
	"CVE-2023-23598": `Linux only: "Arbitrary file read from GTK drag and drop on Linux"`,
	"CVE-2023-23600": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2023-25743": `Firefox Focus only, a browser for Android and iOS: "This bug only affects Firefox Focus. Other versions of Firefox are unaffected."`,
	"CVE-2023-25748": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2023-25749": `Android only: "This bug only affects Firefox for Android. Other versions of Firefox are unaffected."`,
	"CVE-2023-28159": `Android only: "This bug only affects Firefox for Android. Other operating systems are unaffected."`,
	"CVE-2023-29531": `macOS only: "This bug only affects Firefox and Thunderbird for macOS. Other operating systems are unaffected."`,
	"CVE-2023-29541": `Linux only: "This bug only affects Firefox for Linux on certain Distributions. Other operating systems are unaffected"`,
	"CVE-2023-4582":  `macOS only: "This bug only affects Firefox on macOS. Other operating systems are unaffected."`,
	"CVE-2023-5726":  `macOS only: "This issue only affected macOS operating systems. Other operating systems are unaffected."`,
	"CVE-2023-6872":  `Linux (GNOME) only: "Browser tab titles were being leaked by GNOME to system logs."`,
	"CVE-2024-0746":  `Linux only: "A Linux user opening the print preview dialog could have caused the browser to crash."`,
	"CVE-2024-0752":  `macOS only: "A use-after-free crash could have occurred on macOS if a Firefox update were being applied"`,
	"CVE-2024-11691": `Apple hardware only: "This bug only affected the application on Apple M series hardware. Other platforms were unaffected."`,
	"CVE-2024-11698": `macOS only: "This bug only affects the application when running on macOS. Other operating systems are unaffected."`,
	"CVE-2024-11702": `Android only: "Copying sensitive information from Private Browsing tabs on Android"`,
	"CVE-2024-11703": `Android only: "On Android, Firefox may have inadvertently allowed viewing saved passwords"`,
	"CVE-2024-2607":  `32-bit ARM only, of which there is no Windows build: "This issue only affected Armv7-A systems. Other operating systems are unaffected."`,
	"CVE-2024-4765":  `Android only: "This issue only affects Firefox for Android. Other versions of Firefox are unaffected."`,
	"CVE-2024-4766":  `Android only: "This bug only affects Firefox for Android. Other versions of Firefox are unaffected."`,
	"CVE-2024-5687":  `Android only: "This bug only affects Firefox for Android. Other versions of Firefox are unaffected."`,
	"CVE-2024-6600":  `macOS only: "when allocating more than 8192 ints in private shader memory on macOS"`,
	"CVE-2024-6605":  `Android only: "Firefox Android allowed immediate interaction with permission prompts."`,
	"CVE-2024-7523":  `Android only: "This issue only affects Android versions of Firefox."`,
	"CVE-2024-8388":  `Android only: "This bug only affects Firefox on Android. Other operating systems are unaffected."`,
	"CVE-2024-9391":  `Android only: "This bug only affects Firefox Focus for Android. Other versions of Firefox are unaffected."`,
	"CVE-2024-9395":  `Android only: "This bug only affects Firefox for Android. Other versions of Firefox are unaffected."`,
	"CVE-2025-9186":  `Android only: "Spoofing issue in the Address Bar component of Firefox Focus for Android"`,
}

// ProductByID finds a program of the catalog.
func ProductByID(id string) (Product, bool) {
	for _, p := range Catalog {
		if p.ID == id {
			return p, true
		}
	}
	return Product{}, false
}

// InstalledProduct says which program of the catalog a row of the installed
// programs is, and its version as dotted numbers; ok is false for every
// other program and for a version that cannot be read.
func InstalledProduct(name, version string) (p Product, v string, ok bool) {
	name = strings.TrimSpace(name)
	for _, c := range Catalog {
		m := c.Installed.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		switch {
		case c.Java:
			v = javaInstalled(name, version)
			c.OpenJDK = openJDKBuild.MatchString(name)
		case c.FromName && len(m) > 1:
			v = dotted(m[1])
		default:
			v = dotted(version)
		}
		if f := strings.Split(v, "."); c.Parts > 0 && len(f) > c.Parts {
			v = strings.Join(f[:c.Parts], ".")
		}
		return c, v, v != ""
	}
	return Product{}, "", false
}

var (
	dottedRe     = regexp.MustCompile(`^v?(\d{1,9}(?:\.\d{1,9}){0,5})`)
	javaUpdateRe = regexp.MustCompile(`(?i)\b(\d+) Update (\d+)\b`)
	javaURe      = regexp.MustCompile(`^(\d+)u(\d+)`)
)

// dotted returns the dotted numbers a version starts with, or "".
func dotted(s string) string {
	if m := dottedRe.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return m[1]
	}
	return ""
}

// javaVersion reads a Java version as three to five numbers (feature,
// interim, update, patch, extra): 17.0.12, 17.0.21.0.3, 11.0.32.1; and 8u421
// as 8.0.421.
func javaVersion(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = strings.TrimSpace(s[i+1:]) // "Oracle Java SE: 8u421"
	}
	if m := javaURe.FindStringSubmatch(s); m != nil {
		return m[1] + ".0." + m[2]
	}
	d := dotted(s)
	if d == "" {
		return ""
	}
	f := strings.Split(d, ".")
	if f[0] == "1" && len(f) > 1 {
		return "" // 1.8.0_421 and the like: the update is not in the dotted part
	}
	for len(f) < 3 {
		f = append(f, "0")
	}
	if len(f) > 5 {
		f = f[:5]
	}
	return strings.Join(f, ".")
}

// javaPlusRe finds a whole Java version before its build in an installed
// program's name: "Microsoft Build of OpenJDK  17.0.21.1+2 (x64)".
var javaPlusRe = regexp.MustCompile(`(?:^|[^\d.])(\d{1,3}(?:\.\d{1,9}){1,4})\+\d{1,9}\b`)

var (
	// Azul numbers its builds its own way and gives the Java release in
	// brackets: "Azul Zulu JDK 17.54.21 (17.0.13), 64-bit", "Azul Zulu JRE
	// 8.77.0.14 (8u411), 64-bit R01", "Azul Zulu JDK 24.28.83 (24), 64-bit".
	zuluNameRe = regexp.MustCompile(`(?i)\bZulu\b.*\((\d{1,9}u\d{1,9}|\d{1,9}(?:\.\d{1,9}){0,4})\)`)
	// Amazon Corretto 8 shows 1.8.0.432 for its 8.432.06.1.
	corretto8Re = regexp.MustCompile(`^1\.8\.0\.(\d{1,9})$`)
	// openJDKBuild: a Java that is a build of OpenJDK (see Product.OpenJDK8).
	openJDKBuild = regexp.MustCompile(`(?i)OpenJDK|Temurin|\bZulu\b|Corretto`)
	// Oracle's own JDK gives its whole release in its name, a patch release
	// too ("Java(TM) SE Development Kit 26.0.2.1 (64-bit)"), where the version
	// column cannot tell a patch from a build.
	oracleNameRe = regexp.MustCompile(`^Java(?:\(TM\))? SE (?:Development Kit|Runtime Environment) (\d{1,3}(?:\.\d{1,9}){0,4})(?:\s|$)`)
)

func javaInstalled(name, version string) string {
	if m := javaUpdateRe.FindStringSubmatch(name); m != nil {
		return m[1] + ".0." + m[2] // "Java 8 Update 431"
	}
	if m := oracleNameRe.FindStringSubmatch(name); m != nil {
		if v := javaVersion(m[1]); v != "" {
			return v
		}
	}
	if m := zuluNameRe.FindStringSubmatch(name); m != nil {
		return javaVersion(m[1])
	}
	if m := corretto8Re.FindStringSubmatch(strings.TrimSpace(version)); m != nil && strings.Contains(strings.ToLower(name), "corretto") {
		return "8.0." + m[1]
	}
	if m := javaPlusRe.FindStringSubmatch(name); m != nil {
		if v := javaVersion(m[1]); v != "" {
			return v
		}
	}
	// The version column: a fourth number there is a build, or a patch and
	// a build run together (17.0.21.9, 17.0.21.21, 17.0.21.102), never the
	// patch alone.
	v := javaVersion(version)
	if f := strings.Split(v, "."); len(f) > 3 {
		v = strings.Join(f[:3], ".")
	}
	// Java SE numbers releases feature.0.update (8.0.431 for 8u431); a version
	// with another middle number is a maker's own (Zulu 17.54.21) and is not
	// compared, rather than compared as a Java release it is not.
	if f := strings.Split(v, "."); len(f) == 3 && f[1] != "0" {
		return ""
	}
	return v
}

// CompareVersions compares two versions of dotted numbers; a missing number
// counts as 0, so 26.06 and 26.6.0 are equal.
func CompareVersions(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			q, _ = strconv.Atoi(y[i])
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Range is one statement of a record about versions. From is where it starts
// ("" for "every version before"); Lt and Le end it; Eq names one version.
// All names a whole line of releases by its first number: every release of
// it is affected, and none of it is fixed ("18.0" up to "18.*").
//
// Line is a statement about one line of releases only, by its first number,
// and it alone decides for that line: "128" and before 128.6 is 128.0 up to
// 128.6, and 128.6 and later of that line are fixed whatever the other
// statements say (Mozilla's records since 2025, see mozillaFixed). Releases
// is a statement about Mozilla's releases (134, 146.0.1) only, which an ESR
// release (128.6) is not judged by.
type Range struct {
	From     string `json:"from,omitempty"`
	Lt       string `json:"lt,omitempty"`
	Le       string `json:"le,omitempty"`
	Eq       string `json:"eq,omitempty"`
	All      string `json:"all,omitempty"`
	Line     string `json:"line,omitempty"`
	Releases bool   `json:"releases,omitempty"`
}

// mozillaESR reports whether a version is numbered as Mozilla numbers ESR
// releases (128.6, 140.10.2) rather than its releases (134, 146.0.1).
func mozillaESR(v string) bool {
	f := strings.Split(v, ".")
	return len(f) > 1 && f[1] != "0"
}

// What Affects gives instead of a fixed version:
const (
	// LaterThan starts it when the record names the last affected release,
	// not the first fixed one: "a release later than 24.22.0".
	LaterThan = "a release later than "
	// NoFixInLine: the record says every release of the installed version's
	// line is affected, so no update of that line fixes it.
	NoFixInLine = "no release of this line"
)

// ProductCVE is one CVE record about one program of the catalog.
type ProductCVE struct {
	CVE      string  `json:"cve"`
	Product  string  `json:"product"`
	Title    string  `json:"title,omitempty"`
	Severity string  `json:"severity,omitempty"` // critical, high, medium, low or ""
	Ranges   []Range `json:"ranges"`
}

// Products holds the records per program.
type Products struct {
	by map[string][]ProductCVE
	n  int
	// javaPatched holds each Java release (17.0.4) of which Oracle's records
	// name a patch release of Oracle's own (17.0.4.1, 17.0.21.0.2).
	javaPatched map[string]bool
}

// Compared gives the version to compare an installed program with the
// records by: its own, except for a build of OpenJDK that patches a release
// out of turn. Such a build (Temurin 17.0.8.1, 8u265) undoes a regression of
// the release it patches and carries none of the next quarter's fixes, and
// Oracle, which made no such release, names the release patched as the last
// affected one; so the build is compared as that release. Where Oracle's
// records name a patch release of its own of the same release (17.0.4.1,
// 17.0.21.0.2), the builds are numbered as Oracle's and compared as they are.
func (p *Products) Compared(prod Product, v string) string {
	if !prod.Java || !prod.OpenJDK {
		return v
	}
	if base, ok := prod.OpenJDK8Patch[v]; ok {
		return base
	}
	f := strings.Split(v, ".")
	if len(f) <= 3 || p == nil {
		return v
	}
	if base := strings.Join(f[:3], "."); !p.javaPatched[base] {
		return base
	}
	return v
}

// For returns the records about one program.
func (p *Products) For(id string) []ProductCVE {
	if p == nil {
		return nil
	}
	return p.by[id]
}

// Len is the number of records held.
func (p *Products) Len() int {
	if p == nil {
		return 0
	}
	return p.n
}

// SameLine reports whether two versions are of one line of releases of this
// program (see Line). A program without lines has only one.
// monthly reports whether v is one of the monthly releases (see Rolling).
func (p Product) monthly(v string) bool {
	if p.Rolling == 0 {
		return false
	}
	f := strings.Split(v, ".")
	n, err := strconv.Atoi(f[0])
	if err != nil || n < p.Rolling {
		return false
	}
	if len(f) > 1 {
		m, err := strconv.Atoi(f[1])
		return err == nil && m == 0
	}
	return true
}

func (p Product) SameLine(a, b string) bool {
	if p.Line < 0 || p.monthly(a) && p.monthly(b) {
		return true
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if p.Line == 1 || len(x) < 2 || len(y) < 2 {
		return x[0] == y[0]
	}
	return x[0] == y[0] && x[1] == y[1]
}

// Affects says whether the record names this installed version, and the
// version it says the weakness ends at: "" when it gives none, LaterThan and
// a version when it names the last affected release, NoFixInLine when no
// release of the line is fixed.
//
// A record often says "before 5.0.38" and "before 5.1.20" for two lines of
// releases without saying where each line starts. Read one by one, 5.0.40
// would be "before 5.1.20" and wrongly affected. So with several such
// statements, a version counts only against the statement of its own line
// (see Product.Line), or when it is older than all of them. For a program
// without lines the statements are one: before the highest of them.
func (c ProductCVE) Affects(v string, p Product) (bool, string) {
	if v == "" {
		return false, ""
	}
	if p.Java {
		major := strings.SplitN(v, ".", 2)[0]
		for _, r := range c.Ranges {
			last := r.Eq
			if o, ok := p.OpenJDK8[last]; ok && p.OpenJDK {
				last = o // Oracle's 8u441 is OpenJDK's 8u442
			}
			if last != "" && strings.SplitN(last, ".", 2)[0] == major && CompareVersions(v, last) <= 0 {
				return true, LaterThan + last
			}
		}
		return false, ""
	}
	first := strings.SplitN(v, ".", 2)[0]
	for _, r := range c.Ranges {
		if r.Line != "" && r.Line == first {
			if r.below(v) {
				return true, r.fix()
			}
			return false, ""
		}
	}
	var open []Range
	for _, r := range c.Ranges {
		switch {
		case r.Line != "": // about another line only
		// A statement about releases only does not name an ESR build; below
		// Rolling every Thunderbird build is one (128.0.1).
		case r.Releases && (mozillaESR(v) || p.Rolling > 0 && !p.monthly(v)):
		case r.All != "":
			if strings.SplitN(v, ".", 2)[0] == r.All {
				return true, NoFixInLine
			}
		case r.Eq != "":
			if p.LastOfLine && p.SameLine(v, r.Eq) && CompareVersions(v, r.Eq) <= 0 {
				return true, LaterThan + r.Eq
			}
			if CompareVersions(v, r.Eq) == 0 {
				return true, ""
			}
		case r.From == "":
			open = append(open, r)
		case CompareVersions(v, r.From) >= 0 && r.below(v):
			return true, r.fix()
		}
	}
	if len(open) == 1 && open[0].below(v) {
		return true, open[0].fix()
	}
	if len(open) > 1 {
		lowest, hit := open[0], Range{}
		for _, r := range open {
			// Of several statements about the version's own line, the highest
			// end is where the weakness ends.
			if r.below(v) && p.SameLine(v, r.end()) && (hit == (Range{}) || CompareVersions(r.end(), hit.end()) > 0) {
				hit = r
			}
			if CompareVersions(r.end(), lowest.end()) < 0 {
				lowest = r
			}
		}
		if hit != (Range{}) {
			return true, hit.fix()
		}
		if lowest.below(v) {
			return true, lowest.fix()
		}
	}
	return false, ""
}

// fix is what the range says about the version that ends the weakness.
func (r Range) fix() string {
	switch {
	case r.Lt != "":
		return r.Lt
	case r.Le != "":
		return LaterThan + r.Le
	}
	return ""
}

func (r Range) end() string {
	if r.Lt != "" {
		return r.Lt
	}
	return r.Le
}

// below reports whether v is before the end of the range.
func (r Range) below(v string) bool {
	switch {
	case r.Lt != "":
		return CompareVersions(v, r.Lt) < 0
	case r.Le != "":
		return CompareVersions(v, r.Le) <= 0
	}
	return false
}

// cveAffected is the part of a CVE record that names products and versions.
type cveAffected struct {
	Vendor        string       `json:"vendor"`
	Product       string       `json:"product"`
	DefaultStatus string       `json:"defaultStatus"`
	Platforms     []string     `json:"platforms"`
	CPEs          []string     `json:"cpes"`
	Versions      []cveVersion `json:"versions"`
	// assigner and text are the record's CNA and its English description,
	// set by readArchive on the CNA's own entries only (never decoded).
	assigner, text string
}

// cveVersion is one statement of an "affected" entry about versions.
type cveVersion struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	VersionType     string `json:"versionType"`
}

var (
	productOf = func() map[[2]string]string {
		m := map[[2]string]string{}
		for _, p := range Catalog {
			for _, n := range p.Names {
				m[n] = p.ID
			}
		}
		return m
	}()
	exprRe    = regexp.MustCompile(`^(<=|>=|<|=)?\s*(v?\d[0-9A-Za-z.\-]*)$`)
	wholeNum  = regexp.MustCompile(`^v?\d{1,9}(\.\d{1,9}){0,5}$`)
	severityW = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
)

func recordName(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.ReplaceAll(s, "_", " "))), " ")
}

// whole returns s as dotted numbers when it is nothing else, or "".
func whole(s string) string {
	s = strings.TrimSpace(s)
	if !wholeNum.MatchString(s) {
		return ""
	}
	return strings.TrimPrefix(s, "v")
}

// productRanges reads what one "affected" entry says about a program of the
// catalog: the program's id and the version statements that could be read.
// said is whether the entry says anything readable about the program, even
// that no release is affected ("3.13.0a1 before 3.13.0rc2") or that it is about
// other operating systems than Windows only, of which nothing is read.
func productRanges(a cveAffected) (id string, out []Range, said bool) {
	id, ok := productOf[[2]string{recordName(a.Vendor), recordName(a.Product)}]
	if !ok {
		return "", nil, false
	}
	if otherOSOnly(a.Platforms) || cpeOtherOSOnly(a.CPEs) {
		return id, nil, true
	}
	if recordName(a.Vendor) == "git-for-windows" {
		a = gitForWindows(a)
	}
	if r, ok := affectedUnless(a); ok {
		return id, []Range{r}, true
	}
	if id == "chrome" {
		if r, ok := chromeRange(a); ok {
			return id, r, true
		}
	}
	p, _ := ProductByID(id)
	if p.Java {
		for _, j := range javaReleases(a) {
			out = append(out, Range{Eq: j})
		}
		return id, out, len(out) > 0
	}
	for _, v := range a.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "affected") {
			continue
		}
		if r, ok := versionRange(v, p); ok {
			said = true
			if r != (Range{}) {
				out = append(out, r)
			}
		}
	}
	return id, out, said
}

// otherOS are words in the platforms of an entry that name an operating
// system other than Windows.
var otherOS = []string{"macos", "mac os", "os x", "linux", "posix", "unix", "ios", "ipados", "android", "freebsd", "chromeos", "chrome os"}

// otherOSTarget are target_sw values of a CPE 2.3 name that mean a build of
// the product for another operating system than Windows: CISA names Firefox
// for iOS "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:iphone_os:*:*".
var otherOSTarget = map[string]bool{"iphone_os": true, "ipad_os": true, "ipados": true, "android": true, "macos": true, "mac_os_x": true, "mac_os": true, "linux": true}

// cpeOtherOSOnly reports whether an entry has CPEs and every one is a CPE 2.3
// name of a build for another operating system. A CPE that cannot be read
// exactly (escaped characters, not 13 fields) or whose target_sw is "*", "-",
// "windows" or anything else makes it false, and the entry is read as before.
func cpeOtherOSOnly(cpes []string) bool {
	if len(cpes) == 0 {
		return false
	}
	for _, c := range cpes {
		f := strings.Split(c, ":")
		if strings.Contains(c, `\`) || len(f) != 13 || f[0] != "cpe" || f[1] != "2.3" || !otherOSTarget[strings.ToLower(f[10])] {
			return false
		}
	}
	return true
}

// otherOSOnly reports whether an entry's platforms name only other operating
// systems than Windows: ["MacOS"], ["MacOS", "Linux"], ["POSIX"]. Platforms
// that name no operating system ("x86", "Unknown") say nothing, and an entry
// that names Windows ("Windows (Hyper-V)") is read.
func otherOSOnly(platforms []string) bool {
	other := false
	for _, p := range platforms {
		p = strings.ToLower(p)
		if strings.Contains(p, "windows") {
			return false
		}
		for _, w := range otherOS {
			other = other || strings.Contains(p, w)
		}
	}
	return other
}

var (
	// The one sentence the Chrome CNA writes in each record: "<weakness> in
	// <component> in Google Chrome[ on <systems>] prior to <X> allowed ...".
	chromeSentence = regexp.MustCompile(` in Google Chrome(?: on(?: on)? ([A-Za-z][A-Za-z, ]*[A-Za-z]))? prior to (\d{1,9}(?:\.\d{1,9}){3})(?:[^\d.]|\.(?:\D|$)|$)`)
	systemSplit    = regexp.MustCompile(`,\s*|\s+and\s+`)
	// chromeOn are the systems that sentence names, and whether each is
	// Windows (Desktop is Windows, Mac and Linux together).
	chromeOn = map[string]bool{"windows": true, "desktop": true, "mac": false, "macos": false, "linux": false, "chromeos": false, "lacros": false, "android": false, "ios": false}
)

// chromeRange reads an entry of the Chrome CNA. Since 2023 it writes every
// record as one statement "X before X", which the CVE format reads as no
// release at all, and says what it means in one fixed sentence: "in Google
// Chrome prior to X", or "in Google Chrome on Android prior to X". With the
// same X there, the statement is "before X" when the sentence names no
// system or names Windows; when it names other systems only, the entry has
// said that and nothing is read (so CISA's entry, which names no system, does
// not bring it back). ok is false for anything else, which is then read as
// any other entry.
func chromeRange(a cveAffected) (r []Range, ok bool) {
	if a.assigner != "Chrome" || len(a.Versions) != 1 || strings.Count(a.text, "Google Chrome") != 1 {
		return nil, false
	}
	v := a.Versions[0]
	x := whole(v.Version)
	if !strings.EqualFold(strings.TrimSpace(v.Status), "affected") || x == "" || strings.TrimSpace(v.LessThan) != strings.TrimSpace(v.Version) || strings.TrimSpace(v.LessThanOrEqual) != "" {
		return nil, false
	}
	m := chromeSentence.FindAllStringSubmatch(a.text, -1)
	if len(m) != 1 || m[0][2] != x {
		return nil, false
	}
	if m[0][1] == "" {
		return []Range{{Lt: x}}, true
	}
	windows := false
	for _, w := range systemSplit.Split(m[0][1], -1) {
		win, known := chromeOn[strings.ToLower(strings.TrimSpace(w))]
		if !known {
			return nil, false
		}
		windows = windows || win
	}
	if !windows {
		return nil, true // other systems only
	}
	return []Range{{Lt: x}}, true
}

// affectedUnless reads an entry that says every version is affected except
// from one release on: defaultStatus "affected" and the one statement
// "unaffected from 4.98.0" up to "*". Every other shape of such an entry is
// left unread.
func affectedUnless(a cveAffected) (Range, bool) {
	if !strings.EqualFold(strings.TrimSpace(a.DefaultStatus), "affected") || len(a.Versions) != 1 {
		return Range{}, false
	}
	v := a.Versions[0]
	from := whole(v.Version)
	lt, le := strings.TrimSpace(v.LessThan), strings.TrimSpace(v.LessThanOrEqual)
	if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || from == "" || CompareVersions(from, "0") == 0 ||
		!(lt == "*" && le == "" || lt == "" && le == "*") {
		return Range{}, false
	}
	return Range{Lt: from}, true
}

var (
	gfwRelease = regexp.MustCompile(`^(\d{1,9}\.\d{1,9}\.\d{1,9})(?:\.windows\.(\d{1,9})|\((\d{1,9})\))$`)
	gfwPart    = regexp.MustCompile(`^(<=|>=|<|=)?\s*(\S+)$`)
)

// gitForWindows reads the entries of Git for Windows' own records (vendor
// "git-for-windows") in the numbers its installer gives Windows. Its releases
// are tagged 2.55.0.windows.3, also written 2.55.0(3); the installer lists
// .windows.1 as 2.55.0 and .windows.3 as 2.55.0.3 (winget's Git.Git too).
// Only this vendor writes versions so; elsewhere "1.2.0.14(408)" is a build
// number, so this reading is for this vendor alone. A part written another
// way is kept as it is, and is then read or left out as for any entry.
func gitForWindows(a cveAffected) cveAffected {
	one := func(s string) string {
		m := gfwRelease.FindStringSubmatch(strings.TrimSpace(s))
		if m == nil {
			return s
		}
		n, _ := strconv.Atoi(m[2] + m[3])
		switch {
		case n < 1:
			return s
		case n == 1:
			return m[1]
		}
		return m[1] + "." + strconv.Itoa(n)
	}
	expr := func(s string) string {
		parts := strings.Split(s, ",")
		for i, part := range parts {
			if m := gfwPart.FindStringSubmatch(strings.TrimSpace(part)); m != nil && one(m[2]) != m[2] {
				parts[i] = m[1] + " " + one(m[2])
			}
		}
		return strings.Join(parts, ",")
	}
	vs := make([]cveVersion, len(a.Versions))
	for i, v := range a.Versions {
		v.Version, v.LessThan, v.LessThanOrEqual = expr(v.Version), one(v.LessThan), one(v.LessThanOrEqual)
		vs[i] = v
	}
	a.Versions = vs
	return a
}

// mozillaAndroid is the title Mozilla gives a record about its Android
// browsers only: "Spoofing issue in the Downloads component in Firefox for
// Android". It files such records under Firefox and Thunderbird with no
// platform named, so they are left out for those programs: 28 records of 2025
// and 2026 have such a title, every one about Android alone.
var mozillaAndroid = regexp.MustCompile(`^\S.* in (?:the .+ component in )?(?:Firefox for Android|Firefox Focus for Android|Firefox and Firefox Focus for Android|Firefox for Android and Firefox Focus for Android)$`)

// mozillaFixed reads the entries Mozilla writes since 2025: no defaultStatus,
// no platforms, and only "unaffected" statements of versionType rpm, each
// from the release that fixed it: "128.6" up to "128.*" for a fix in one line
// of releases, and exactly one "134" up to "*" for the newest fix. Each such
// record's description ends "This vulnerability was fixed in Firefox 134,
// Firefox ESR 128.6, Thunderbird 134, and Thunderbird 128.6." and names
// exactly these versions (1,306 records of 2025 and 2026 in the archive of
// 2026-12; none of them gives anything else). "Fixed in 134" is what Mozilla's
// records before 2025 wrote as affected before 134, so that is how it is read.
//
// Firefox's entry is about Firefox ESR too. Firefox numbers its releases 134
// or 146.0.1 and ESR's 128.6 or 140.10.2, and the description says the same of
// every one of these statements, so a statement goes to the program its
// number is of. An ESR statement is about its own line only, and so is a
// release one up to "157.*". The newest release fix ends every older release
// that no statement of its own line names, but no ESR release (Releases).
// Thunderbird numbers its releases and ESR's the same way, and both are one
// program here. Any other entry gives nil.
func mozillaFixed(a cveAffected) map[string][]Range {
	product := recordName(a.Product)
	if recordName(a.Vendor) != "mozilla" || product != "firefox" && product != "thunderbird" ||
		strings.TrimSpace(a.DefaultStatus) != "" || len(a.Platforms) > 0 || len(a.Versions) == 0 {
		return nil
	}
	type statement struct{ fixed, line string }
	var all []statement
	newest := 0
	for _, v := range a.Versions {
		x, le := whole(v.Version), strings.TrimSpace(v.LessThanOrEqual)
		if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || !strings.EqualFold(strings.TrimSpace(v.VersionType), "rpm") ||
			x == "" || CompareVersions(x, "0") == 0 || strings.TrimSpace(v.LessThan) != "" {
			return nil
		}
		s := statement{fixed: x, line: strings.SplitN(x, ".", 2)[0]}
		switch le {
		case "*":
			newest++
			s.line = ""
		case s.line + ".*":
		default:
			return nil
		}
		all = append(all, s)
	}
	if newest != 1 {
		return nil
	}
	out := map[string][]Range{}
	lines := map[string]map[string]string{} // program, line: lowest fix
	for _, s := range all {
		pid := product
		if mozillaESR(s.fixed) {
			if product == "firefox" {
				pid = "firefox-esr"
			}
			if s.line == "" {
				s.line = strings.SplitN(s.fixed, ".", 2)[0] // ESR's newest fix is about its own line
			}
		}
		if s.line == "" {
			out[pid] = append(out[pid], Range{Lt: s.fixed, Releases: true})
			continue
		}
		if lines[pid] == nil {
			lines[pid] = map[string]string{}
		}
		if low := lines[pid][s.line]; low == "" || CompareVersions(s.fixed, low) < 0 {
			lines[pid][s.line] = s.fixed // two fixes in one line: fixed from the first
		}
	}
	for pid, m := range lines {
		ns := make([]string, 0, len(m))
		for n := range m {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return CompareVersions(ns[i], ns[j]) < 0 })
		for _, n := range ns {
			out[pid] = append(out[pid], Range{Line: n, Lt: m[n]})
		}
	}
	if product == "firefox" {
		for _, pid := range []string{"firefox", "firefox-esr"} {
			if out[pid] == nil {
				out[pid] = []Range{} // said, even with nothing for this program
			}
		}
	}
	return out
}

// javaSE are the product names in Oracle's Java entries whose releases are
// numbered as Java SE's ("Java SE Embedded: 8u281" beside "Java SE: 8u281").
var javaSE = map[string]bool{"java se": true, "oracle java se": true, "java se embedded": true, "oracle java se embedded": true}

// javaReleases reads the releases of Java SE an entry about Java names, each
// the last affected release of its line. Oracle's records of 2017 to 2020
// (product "Java") give one list per product, split over the statements where
// the list had commas: "Java SE: 6u171", "7u161", "8u152", "9.0.1; Java SE
// Embedded: 8u151; JRockit: R28.3.16" (CVE-2018-2579), or "Java SE: 7u231,
// 8u221, 11.0.4, 13" (CVE-2019-2894). A product's name holds for the releases
// after it up to the next name; releases under any other name (JRockit, Java
// Advanced Management Console, GraalVM) are not Java SE's and are left out.
// In an entry whose product names GraalVM too, only a release labeled Java SE
// is read: a bare number there could be GraalVM for JDK's, which uses the
// same numbers.
func javaReleases(a cveAffected) []string {
	labelled := strings.Contains(recordName(a.Product), "graalvm")
	var out []string
	name := ""
	for _, v := range a.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "affected") || v.LessThan != "" || v.LessThanOrEqual != "" {
			continue
		}
		for _, part := range strings.Split(v.Version, ";") {
			if i := strings.LastIndex(part, ":"); i >= 0 {
				name, part = recordName(part[:i]), part[i+1:]
			}
			if name == "" && labelled || name != "" && !javaSE[name] {
				continue
			}
			for _, item := range strings.Split(part, ",") {
				if j := javaRelease(item); j != "" {
					out = append(out, j)
				}
			}
		}
	}
	return out
}

// javaRelease reads a version of an entry about Java SE, or "" for one that is
// not of Java SE. Oracle lists GraalVM in the same records ("Oracle GraalVM
// Enterprise Edition:21.3.8") with numbers of its own that look like Java's,
// and Java SE 9 and later number releases feature.0.update, so 21.3.8 cannot
// be one.
func javaRelease(s string) string {
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Contains(strings.ToLower(s[:i]), "graalvm") {
		return ""
	}
	// Oracle's Java SE 8 Enterprise Performance Pack ("8u431-perf",
	// "8u511b33-perf", "8u511-perf-b32") is another edition, built on a later
	// HotSpot (its CPE says sw_edition "enterprise_performance"): a statement
	// about it is not about Java 8.
	if strings.Contains(strings.ToLower(s), "-perf") {
		return ""
	}
	j := javaVersion(s)
	if f := strings.Split(j, "."); len(f) >= 3 && f[1] != "0" {
		if major, _ := strconv.Atoi(f[0]); major >= 9 {
			return ""
		}
	}
	return j
}

var (
	pythonPre = regexp.MustCompile(`^(\d{1,9}\.\d{1,9}\.\d{1,9})(?:a|b|rc)\d{1,9}$`)
	semverPre = regexp.MustCompile(`^v?(\d{1,9}(?:\.\d{1,9}){1,3})-(?:rc|alpha|beta)\.?\d{0,9}$`)
	lineEnd   = regexp.MustCompile(`^(\d{1,9})\.\*$`)
	// testedBuild is ZDI's way of naming the one Windows build it tested.
	testedBuild = regexp.MustCompile(`^(\d{1,9}(?:\.\d{1,9}){1,3}) \((?:x64|64-bit)\)$`)
)

// release reads a version of a statement as dotted numbers. A prerelease
// ("3.14.0a1", "2.50.0-rc0") is read as the release it comes before: for the
// final releases installed on a computer, "from 3.14.0a1" is "from 3.14.0"
// and "before 3.14.5rc1" is "before 3.14.5". pre says it was one.
func release(s, versionType string) (v string, pre bool) {
	if w := whole(s); w != "" {
		return w, false
	}
	s = strings.TrimSpace(s)
	if strings.EqualFold(strings.TrimSpace(versionType), "python") {
		if m := pythonPre.FindStringSubmatch(s); m != nil {
			return m[1], true
		}
	}
	if m := semverPre.FindStringSubmatch(s); m != nil {
		return m[1], true
	}
	return "", false
}

// versionRange reads one "affected" statement of an entry. A statement that
// names no release at all is read as the zero Range.
func versionRange(v cveVersion, p Product) (Range, bool) {
	from, fromPre := release(v.Version, v.VersionType)
	if from != "" && CompareVersions(from, "0") == 0 {
		from = ""
	}
	lt, ltPre := release(v.LessThan, v.VersionType)
	if s := strings.TrimSpace(v.LessThan); lt == "" && strings.HasPrefix(s, "<") && !strings.HasPrefix(s, "<=") {
		// "< 24.8.4" in lessThan (The Document Foundation): the "<" says
		// again what the field says. A "<" with no release after it stays
		// unread.
		lt, ltPre = release(s[1:], v.VersionType)
	}
	le, lePre := release(v.LessThanOrEqual, v.VersionType)
	if lePre {
		// "up to and including 3.14.5rc1" is "before 3.14.5" for releases.
		if lt == "" {
			lt = le
		}
		le = ""
	}
	switch {
	case lt != "":
		if from != "" && CompareVersions(from, lt) >= 0 {
			// "3.13.0a1 before 3.13.0a3" names prereleases only: no release
			// at all, which the maker has said. Two releases,
			// "120.0.6099.224 before 120.0.6099.224", name nothing, which no
			// record means: the statement is not read.
			return Range{}, fromPre || ltPre
		}
		return Range{From: from, Lt: lt}, true
	case le != "":
		if p.LastAffected && from != "" && CompareVersions(from, le) == 0 {
			// "24.22.0 up to and including 24.22.0": the last affected
			// release of the line, which is affected from its start.
			return Range{From: strings.SplitN(le, ".", 2)[0], Le: le}, true
		}
		if from != "" && CompareVersions(from, le) > 0 {
			return Range{}, fromPre
		}
		return Range{From: from, Le: le}, true
	case wholeLine(v) != "":
		return Range{All: wholeLine(v)}, true
	case strings.TrimSpace(v.LessThan) != "" || strings.TrimSpace(v.LessThanOrEqual) != "":
		return Range{}, false // an end that is not a version ("*", a web address)
	case from != "":
		if fromPre {
			// "2.50.0-rc0" alone names that prerelease only, no release.
			return Range{}, true
		}
		return Range{Eq: from}, true
	}
	// ZDI names the build it tested as Windows shows it: "24.08 (x64)",
	// "7.11 (64-bit)". One release, as its plain "24.06" is.
	if m := testedBuild.FindStringSubmatch(strings.TrimSpace(v.Version)); m != nil {
		return Range{Eq: m[1]}, true
	}
	return versionExpr(v.Version)
}

// wholeLine reads "18.0" up to "18.*", which the CVE format defines as the
// whole 18.x line of releases, as its first number; "" for anything else.
func wholeLine(v cveVersion) string {
	m := lineEnd.FindStringSubmatch(strings.TrimSpace(v.LessThan))
	if m == nil || strings.TrimSpace(v.LessThanOrEqual) != "" {
		return ""
	}
	if from := whole(v.Version); from == "" || CompareVersions(from, m[1]) != 0 {
		return ""
	}
	return m[1]
}

// versionExpr reads a statement written as an expression in the version:
// ">= 4.0.0, < 4.0.6", "< 2.39.4", "<= 1.1.5". A part given twice is a list
// ("20.12.0, 21.7.2, 18.20.0"), not a range, and is not read.
func versionExpr(s string) (Range, bool) {
	if strings.TrimSpace(s) == "" {
		return Range{}, false
	}
	var r Range
	for _, part := range strings.Split(s, ",") {
		m := exprRe.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return Range{}, false
		}
		// A prerelease is read as the release it comes before, which is exact
		// only as a start (">= 2.44.0-rc0") or a "before" end ("< 2.45.0-rc1").
		rv, pre := release(m[2], "")
		if rv == "" || pre && m[1] != ">=" && m[1] != "<" {
			return Range{}, false
		}
		f := &r.Eq
		switch m[1] {
		case "<":
			f = &r.Lt
		case "<=":
			f = &r.Le
		case ">=":
			f = &r.From
		}
		if *f != "" {
			return Range{}, false
		}
		*f = rv
	}
	if (r.Eq != "") == (r.Lt != "" || r.Le != "") || (r.Eq != "" && r.From != "") {
		return Range{}, false
	}
	if r.From != "" && CompareVersions(r.From, "0") == 0 {
		r.From = ""
	}
	return r, true
}

func uniqRanges(in []Range) []Range {
	seen := map[Range]bool{}
	var out []Range
	for _, r := range in {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// productHeader is the first line of the index.
type productHeader struct {
	Catalog int `json:"catalog"`
}

func encodeProducts(list []ProductCVE) []byte {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Product != list[j].Product {
			return list[i].Product < list[j].Product
		}
		return list[i].CVE < list[j].CVE
	})
	var b strings.Builder
	h, _ := json.Marshal(productHeader{productCatalog})
	b.Write(h)
	b.WriteByte('\n')
	for _, c := range list {
		line, _ := json.Marshal(c)
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// ParseProductIndex reads the index. Every value is checked again: the index
// is a file in the data folder like any other. An index made for another
// catalog is refused, so it is made again.
func ParseProductIndex(r io.Reader) (*Products, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	if !sc.Scan() {
		return nil, errors.New("product index: empty")
	}
	var h productHeader
	if json.Unmarshal(sc.Bytes(), &h) != nil || h.Catalog != productCatalog {
		return nil, errors.New("product index: made for another list of programs")
	}
	out := &Products{by: map[string][]ProductCVE{}, javaPatched: map[string]bool{}}
	for sc.Scan() {
		var c ProductCVE
		if json.Unmarshal(sc.Bytes(), &c) != nil || !ssvcNameRe.MatchString(c.CVE) {
			continue
		}
		if p, ok := ProductByID(c.Product); !ok || p.NotHere[c.CVE] != "" {
			continue
		}
		var keep []Range
		for _, g := range c.Ranges {
			ok := g != (Range{}) && !strings.Contains(g.All, ".") && !strings.Contains(g.Line, ".") &&
				(g.Line == "" || g.Lt != "" && g.From == "" && g.Le == "" && g.Eq == "" && g.All == "") &&
				(!g.Releases || g.Line == "" && g.Lt != "" && g.From == "" && g.Le == "" && g.Eq == "" && g.All == "")
			for _, v := range []string{g.From, g.Lt, g.Le, g.Eq, g.All, g.Line} {
				ok = ok && (v == "" || whole(v) == v)
			}
			if ok {
				keep = append(keep, g)
			}
		}
		if len(keep) == 0 {
			continue
		}
		c.Ranges = keep
		c.Title = firstRunes(Clean(c.Title), 200)
		if !severityW[c.Severity] {
			c.Severity = ""
		}
		out.by[c.Product] = append(out.by[c.Product], c)
		out.n++
		if c.Product == "java" {
			for _, g := range c.Ranges {
				if f := strings.Split(g.Eq, "."); len(f) > 3 {
					out.javaPatched[strings.Join(f[:3], ".")] = true
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func firstRunes(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"whitehat/internal/collect"
	"whitehat/internal/decide"
	"whitehat/internal/feeds"
	"whitehat/internal/notify"
)

// consoleLine reads one line from the keyboard of this window itself, not
// from whatever the program that started whitehat handed it as input: the
// confirmation must be typed by the person at the window.
func consoleLine() (string, error) {
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("this needs a window with a keyboard to confirm in: %v", err)
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// confirmAnswers is "whitehat decisions -confirm": it shows the answers "I
// expect this" that wait in the environment folder and, when the person at
// this window types YES, keeps them where only administrators can change
// them. Until then such an answer sets no finding aside. There is no flag
// that skips the question: a program running as the owner can start this
// command, and Windows' own prompt does not say which answers it is about.
func confirmAnswers(dir string, pause bool) (err error) {
	if pause {
		defer func() {
			if err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			consoleLine()
		}()
	}
	waiting := decide.Waiting(dir)
	if len(waiting) == 0 {
		fmt.Println("No answer waits for your confirmation.")
		return nil
	}
	if !collect.Elevated() {
		return fmt.Errorf("%d answer(s) wait for your confirmation, and confirming needs administrator rights. Run this from an elevated prompt:\n    whitehat decisions -confirm -env %s\nor press \"Confirm my answers\" on the page", len(waiting), dir)
	}
	// The newest answer about each finding is shown; earlier ones about the
	// same finding are kept with it.
	newest := map[string]int{}
	var order []string
	for i, d := range waiting {
		k := d.Host + "\x00" + d.Key
		if _, seen := newest[k]; !seen {
			order = append(order, k)
		}
		newest[k] = i
	}
	fmt.Printf("These answers \"I expect this\" wait for your confirmation. Each takes its finding out of the open ones and out of the score.\n\n")
	for n, k := range order {
		d := waiting[newest[k]]
		always := ""
		if d.Standing {
			always = "  ALWAYS: also when it lists something more"
		}
		sev := d.Severity
		if sev == "" {
			sev = "severity not noted"
		}
		fmt.Printf("%2d. [%s] %s: %s%s\n    answered %s", n+1, feeds.Clean(sev), feeds.Clean(d.Host), feeds.Clean(d.Title), always, d.At.UTC().Format("2006-01-02 15:04 UTC"))
		if d.Note != "" {
			fmt.Printf(", with the words %q", feeds.Clean(d.Note))
		}
		fmt.Println()
	}
	if more := len(waiting) - len(order); more > 0 {
		fmt.Printf("\nand %d earlier answer(s) about the same findings.\n", more)
	}
	fmt.Print("\nAre these all yours? An answer you did not give means a program on this computer wrote it: then type anything else, and look at the finding it is about.\nType YES to confirm them: ")
	line, err := consoleLine()
	if err != nil {
		return err
	}
	if line != "YES" {
		return fmt.Errorf("not confirmed; nothing was changed, and the answers still wait")
	}
	if err := decide.Confirm(dir, waiting); err != nil {
		return err
	}
	fmt.Printf("Confirmed %d answer(s) about %d finding(s). They count from now on.\n", len(waiting), len(order))
	// A second witness, away from this computer.
	tellAwayAnchored(context.Background(), dir, notify.Answers, len(order), "")
	return nil
}

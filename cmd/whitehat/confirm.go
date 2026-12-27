package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"whitehat/internal/collect"
	"whitehat/internal/confirm"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
	"whitehat/internal/notify"
	"whitehat/internal/wording"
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
func confirmAnswers(dir string, pause bool, fs *flag.FlagSet) (err error) {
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
		n := "1 answer waits"
		if len(waiting) != 1 {
			n = fmt.Sprintf("%d answers wait", len(waiting))
		}
		return needsAdmin(n+" for your confirmation, and confirming needs administrator rights (\"Confirm my answers\" on whitehat's page asks for them too)", fs, map[string]string{"env": dir})
	}
	list, findings := confirmList(dir, waiting)
	fmt.Printf("These answers \"I expect this\" wait for your confirmation. Each takes its finding out of the open ones and out of the score.\nThe titles and how serious each is, in [ ], come from your environment folder, which any program running as you can change; the line \"about ...\" under each is whitehat's own.\n\n")
	fmt.Print(list)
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
	fmt.Printf("Confirmed %s about %s. From now on that is what whitehat goes by.\n", wording.Count(len(waiting), "answer", "answers"), wording.Count(findings, "finding", "findings"))
	// A second witness, away from this computer.
	tellAwayAnchored(context.Background(), dir, notify.Answers, findings, "")
	return nil
}

// confirmList is what the window shows of the answers that wait, under the
// title and severity the newest assessment gives each finding (confirm.List).
func confirmList(dir string, waiting []decide.Decision) (string, int) {
	latest, err := fix.Latest(dir)
	if err != nil {
		latest = nil
	}
	return confirm.List(waiting, latest)
}

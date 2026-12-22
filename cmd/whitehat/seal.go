package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/hidden"
	"whitehat/internal/notify"
	"whitehat/internal/seal"
	"whitehat/internal/wording"
)

// cmdSeal is "whitehat seal": the owner signs the charter with a passphrase.
// From then on a change to the charter that was not sealed again switches
// whitehat's powers off (internal/seal). It reads the passphrase from the
// keyboard and nowhere else, stores it nowhere, and reaches nothing.
func cmdSeal(args []string) error {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	status := fs.Bool("status", false, "say whether the charter is sealed and whether the seal holds; asks for nothing")
	remove := fs.Bool("remove", false, "take the seal off (needs the passphrase)")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("seal needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if *status {
		// A folder without a charter has nothing to seal. Saying "not sealed"
		// there would read as an answer about a charter that is somewhere else.
		if _, err := os.Stat(filepath.Join(dir, "CHARTER.md")); err != nil {
			return fmt.Errorf("there is no CHARTER.md in %s, so there is nothing sealed or unsealed here. Is -env the right folder?", dir)
		}
		st := seal.Check(dir)
		seal.Record(dir, st, whoRuns(), time.Now()) // whoever notices a broken seal writes it down
		printSeal(dir, st)
		return nil
	}
	if *remove {
		pass, err := readPassphrase("Passphrase of the seal: ")
		if err != nil {
			return err
		}
		if err := seal.Remove(dir, pass); err != nil {
			return err
		}
		fmt.Println("The seal is off. The charter is again trusted as it is, whoever changes it.")
		return nil
	}
	// The charter is read as the file says, to refuse to seal one with
	// problems and to note whether it allows messages to the owner.
	raw, err := os.ReadFile(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	c, err := charter.Parse(string(raw))
	if err != nil {
		return fmt.Errorf("the charter has problems, so it was not sealed: %v", err)
	}
	before := seal.Check(dir)
	if before.Tripped() {
		// The charter that broke the seal is kept before the owner signs over it.
		seal.Record(dir, before, whoRuns(), time.Now())
		fmt.Println("The seal is broken: " + before.Why() + ".")
		fmt.Println("Sealing now says that the charter as it is at this moment is yours. Read it first:")
		fmt.Println("  " + filepath.Join(dir, "CHARTER.md"))
		fmt.Printf("  auto_actions: %s, also: %s, emergency_isolation: %s, remote_fixes: %s, model_fixes: %s, cloud_models: %s\n",
			c.Rules.AutoActions, strings.Join(c.Rules.AutoAlso, ","), c.Rules.EmergencyIsolation, c.Rules.RemoteFixes, c.Rules.ModelFixes, cloudNames(c.Rules.CloudModels))
	}
	pass, err := readPassphrase("Passphrase for the seal: ")
	if err != nil {
		return err
	}
	if !before.Sealed {
		again, err := readPassphrase("The same passphrase again: ")
		if err != nil {
			return err
		}
		if again != pass {
			return fmt.Errorf("the two were not the same; nothing was sealed")
		}
	}
	// The charter that is sealed is the one that was just shown.
	shown := sha256.Sum256(raw)
	st, err := seal.MakeFor(dir, pass, hex.EncodeToString(shown[:]), c.Rules.Notifications == "urgent", time.Now())
	if st.Sealed {
		seal.Record(dir, st, whoRuns(), time.Now())
		printSeal(dir, st)
	}
	if err != nil {
		return err
	}
	if !before.Sealed {
		fmt.Println("Keep the passphrase somewhere that is not this computer. It is stored nowhere, and without it the seal can only be taken off by an administrator deleting it by hand.")
	}
	return nil
}

func whoRuns() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

func printSeal(dir string, st seal.Status) {
	switch {
	case !st.Sealed:
		fmt.Println("Not sealed: the charter is trusted as it is, whoever changes it. To seal it: whitehat seal -env " + wording.Arg(dir))
		return
	case st.Tripped():
		fmt.Println("SEAL BROKEN: " + st.Why() + ".")
		if _, ok := seal.SealedCharter(dir); ok {
			fmt.Println("whitehat ignores the charter as it is now and keeps to the one you sealed, so the change neither widens what it may do nor switches anything off.")
		} else {
			fmt.Println("The sealed copy is gone too, so whitehat changes nothing: it does not act alone, fix, cut the network or reach another host. It keeps watching and reporting.")
		}
		fmt.Println("If the change was yours, seal again: whitehat seal -env " + wording.Arg(dir))
		fmt.Println("If it was not, somebody who can write this folder tried to change what whitehat may do. The record is " + filepath.Join(dir, "agent", seal.TripLog))
	default:
		fmt.Printf("Sealed %s with key %s. The charter is the one that was sealed.\n", st.Made.Local().Format("2006-01-02 15:04"), st.KeyID)
	}
	switch {
	case !st.Pinned:
		fmt.Println("Note: the key's name is not kept beside the program, so somebody could delete the seal unnoticed. Run whitehat seal once as an administrator.")
	case st.PinProblem != "":
		fmt.Println("Note: the key's name beside the program is not safe from a person without administrator rights: " + st.PinProblem)
	}
	if st.Switched {
		fmt.Println("Note: the row share_decisions or notifications was changed since the seal was made. Those two switches are not under the seal; everything else in the charter is as you sealed it.")
	}
	if st.ProgramChanged {
		fmt.Println("Note: whitehat itself is another file than when the seal was made. After an update of yours that is expected.")
	}
	if p := seal.ChainProblem(dir); p != "" {
		fmt.Println("Note: " + p + ".")
	}
}

// sealWatch is the tripwire: it checks the seal, writes a broken one down
// once, and tells the owner the first time. A round and the news check call it.
func sealWatch(ctx context.Context, dir string, pop bool) seal.Status {
	st := seal.Check(dir)
	if !st.Sealed {
		return st
	}
	isNew, err := seal.Record(dir, st, whoRuns(), time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the broken seal could not be written down:", err)
	}
	if !st.Tripped() {
		offWatch(ctx, dir, st)
		shareWatch(ctx, dir, st)
		return st
	}
	fmt.Fprintln(os.Stderr, "whitehat: THE SEAL IS BROKEN ("+st.Why()+"). The changed charter is ignored until the owner seals again: whitehat seal -env "+wording.Arg(dir))
	if !isNew {
		return st
	}
	// The message goes when the sealed charter allowed messages: the charter
	// as it is now is not the owner's word, and may have been changed to
	// forbid them.
	anchor := evidence(dir, "seal", map[string]string{"why": st.Why()}, []string{filepath.Join(dir, "CHARTER.md"), filepath.Join(dir, "agent", seal.TripLog)})
	if _, ok := notify.Load(dir); ok && st.Notify {
		if err := notify.SendAnchored(ctx, dir, notify.Seal, 1, anchor, time.Now().UTC(), nil); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: the message to you was not sent:", err)
		}
	}
	if pop {
		messageBox("whitehat: its rules were changed", "The charter of whitehat was changed without your passphrase. whitehat ignores the change and keeps to the charter you sealed, until you seal again. If that was not you, somebody on this computer tried to change what whitehat may do.")
	}
	return st
}

// offWatch tells the owner once when phone messages were switched off after
// the charter was sealed with them on. That switch is not under the seal, so
// anyone who can write the charter can press it; this one message is what
// keeps that from going unnoticed. It goes on the word of the seal, as the
// message about a broken seal does, because the charter now says "off".
func offWatch(ctx context.Context, dir string, st seal.Status) {
	off := false
	if st.Intact() && st.Notify {
		c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
		off = err == nil && c.Rules.Notifications != "urgent"
	}
	if !seal.OffNews(dir, off) {
		return
	}
	if _, ok := notify.Load(dir); !ok {
		return
	}
	now := time.Now()
	if err := notify.Send(ctx, dir, notify.Off, 1, now.UTC(), nil); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the message that phone messages were switched off was not sent:", err)
		return
	}
	if err := seal.OffTold(dir, now); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that the message went, so it will go again:", err)
	}
}

// shareWatch tells the owner once when sharing of decisions was switched on
// after the charter was sealed without it. Like the switch for phone
// messages, it is not under the seal, and it decides what leaves this
// computer; this one message keeps a press by somebody else from going
// unnoticed. It goes on the word of the seal: when the seal was made with
// phone messages on, whatever the charter says about them now.
func shareWatch(ctx context.Context, dir string, st seal.Status) {
	on := false
	if st.Intact() && st.Notify {
		if raw, ok := seal.SealedCharter(dir); ok {
			was, err1 := charter.Parse(string(raw))
			c, err2 := charter.Load(filepath.Join(dir, "CHARTER.md"))
			on = err1 == nil && err2 == nil && was.Rules.ShareDecisions != "pool" && c.Rules.ShareDecisions == "pool"
		}
	}
	if !seal.ShareNews(dir, on) {
		return
	}
	if _, ok := notify.Load(dir); !ok {
		return
	}
	now := time.Now()
	if err := notify.Send(ctx, dir, notify.Shared, 1, now.UTC(), nil); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the message that sharing was switched on was not sent:", err)
		return
	}
	if err := seal.ShareTold(dir, now); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that the message went, so it will go again:", err)
	}
}

// keyboard is the one reader of the passphrase prompts: a second reader would
// lose what the first had already taken in.
var keyboard = bufio.NewReader(os.Stdin)

// readPassphrase reads one line from the keyboard without showing it.
func readPassphrase(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	restore, unseen := hidden.Input()
	line, err := keyboard.ReadString('\n')
	restore()
	if unseen {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil && line == "" {
		return "", fmt.Errorf("no passphrase was typed")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// sealGate refuses a change while the seal is broken, in words that say why:
// without it the refusal would read as "the charter says none".
func sealGate(dir string) error {
	if st := seal.Check(dir); st.Tripped() {
		if _, ok := seal.SealedCharter(dir); ok {
			return nil // the sealed charter rules, and the caller has loaded that one
		}
		return fmt.Errorf("the seal on the charter is broken (%s), so whitehat changes nothing. If the change was yours, seal again: whitehat seal -env %s", st.Why(), wording.Arg(dir))
	}
	return nil
}

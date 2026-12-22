package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/notify"
	"whitehat/internal/wording"
)

// cmdNotify is "whitehat notify": where whitehat sends a short message when
// it needs the owner urgently (see internal/notify). Without options it says
// how things stand.
func cmdNotify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notify", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	to := fs.String("to", "", "the address messages are posted to, for example the topic of your own ntfy: https://host/topic")
	label := fs.String("label", "", "with -to: your own short name for this computer, placed in each message (optional; without it a message says \"a computer\")")
	test := fs.Bool("test", false, "send a test message now")
	off := fs.Bool("off", false, "forget the address; nothing is sent after that")
	setup := fs.Bool("setup", false, "do it all in one step: make an address nobody can guess, switch the charter's rule on (the one row notifications | urgent) and say what to do on the phone")
	server := fs.String("server", "", "with -setup: your own ntfy server, like https://ntfy.example (without it: "+notify.DefaultServer+")")
	fs.Parse(args)
	if *env == "" {
		return fmt.Errorf("notify needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	charterPath := filepath.Join(dir, "CHARTER.md")
	c, err := charter.Load(charterPath)
	if err != nil {
		return err
	}
	if *setup {
		if *to != "" || *off {
			return fmt.Errorf("-setup makes the address itself; it does not go together with -to or -off")
		}
		if !notify.ValidLabel(*label) {
			return fmt.Errorf("the label may hold lower-case letters, digits, dot, dash and underscore, at most 31 characters")
		}
		allowedBefore := c.Rules.Notifications == "urgent"
		t, had := notify.Load(dir)
		if had && *server != "" {
			return fmt.Errorf("an address is already set. Forget it first (whitehat notify -env %s -off) to make a new one on another server", wording.Arg(dir))
		}
		if !had {
			if t.URL, err = notify.NewAddress(*server); err != nil {
				return err
			}
		}
		if *label != "" {
			t.Label = *label
		}
		if err := notify.Set(dir, t); err != nil {
			return err
		}
		if err := charter.SetNotifications(charterPath, true, "whitehat notify -setup", time.Now()); err != nil {
			return err
		}
		if c, err = charter.Load(charterPath); err != nil {
			return err
		}
		agent.AcceptRule(dir, "notifications", c)
		if had {
			fmt.Println("The address that was set is kept.")
		} else {
			fmt.Println("An address is made and kept in the environment folder (agent/notify-to.json).")
		}
		if allowedBefore {
			fmt.Println("The charter already says notifications: urgent.")
		} else {
			fmt.Println("The charter now says notifications: urgent. That one row was written, and the change is noted in " + charter.ChangesLog + ".")
		}
		fmt.Print(phoneSteps(t.URL))
		if !*test {
			fmt.Printf("Then send a test:\n  whitehat notify -env %s -test\n", wording.Arg(dir))
			return nil
		}
	}
	allowed := c.Rules.Notifications == "urgent"
	switch {
	case *setup:
	case *off:
		if err := notify.Clear(dir); err != nil {
			return err
		}
		fmt.Println("The address is forgotten. whitehat sends no message.")
		return nil
	case *to != "":
		if err := notify.Set(dir, notify.To{URL: *to, Label: *label}); err != nil {
			return err
		}
		fmt.Println("The address is set. It is kept in the environment folder (agent/notify-to.json): treat it like a password, because anyone who knows it can read or send on it.")
	case *label != "":
		return fmt.Errorf("-label goes together with -to")
	}
	if *test {
		if !allowed {
			return fmt.Errorf("the charter says notifications: %s, so nothing is sent, not even a test. Add the rule  notifications | urgent  to CHARTER.md first", c.Rules.Notifications)
		}
		if err := notify.Send(ctx, dir, notify.Test, 0, time.Now().UTC(), nil); err != nil {
			return fmt.Errorf("the test message was not sent: %v", err)
		}
		fmt.Println("The test message was sent. If it did not arrive, the address is not the one you read.")
		return nil
	}
	t, set := notify.Load(dir)
	fmt.Printf("Charter: notifications: %s.\n", c.Rules.Notifications)
	if set {
		who := "a computer"
		if t.Label != "" {
			who = t.Label
		}
		fmt.Printf("An address is set. Messages call this computer %q.\n", who)
	} else {
		fmt.Println("No address is set.")
	}
	switch {
	case allowed && set:
		fmt.Println("whitehat sends a message when a round has new urgent things for you, and when the live watch sees signs of an attack.")
	default:
		fmt.Println("whitehat sends no message: that takes both the rule  notifications | urgent  in CHARTER.md and an address (-to).")
	}
	if l, ok := notify.LastSent(dir); ok {
		how := "went through"
		if !l.OK {
			how = "failed: " + l.Note
		}
		fmt.Printf("The last message (%s, %s) %s.\n", l.Kind, l.At.UTC().Format("2006-01-02 15:04 UTC"), how)
	}
	_, text, _ := notify.Message(notify.Urgent, 2, t.Label)
	fmt.Printf("A message holds fixed words, a count and that name, and nothing else. For example:\n  %s\n", text)
	return nil
}

// phoneSteps says what the owner does on the phone to receive the messages.
func phoneSteps(address string) string {
	server, topic, ok := notify.Parts(address)
	if !ok {
		return "On your phone, subscribe to this address in the app of the service:\n  " + address + "\n"
	}
	s := "On your phone:\n  1. Install the app \"ntfy\" (Google Play, F-Droid or the App Store).\n  2. In it, press + (Subscribe to topic) and type this topic:\n       " + topic + "\n"
	if server != notify.DefaultServer {
		s += "     Tick \"Use another server\" and type: " + server + "\n"
	}
	return s + "Treat the topic like a password: anyone who knows it can read and send on it.\n"
}

// tellAway sends one message if the charter allows it and an address is set,
// and says on the terminal when it could not. It is what the round and the
// live watch call; the charter is read again each time. A test puts its own
// here.
var tellAway = func(ctx context.Context, dir, kind string, count int) {
	tellAwayAnchored(ctx, dir, kind, count, "")
}

// tellAwayAnchored is tellAway with the anchor of the evidence record in the
// message, when there is one.
func tellAwayAnchored(ctx context.Context, dir, kind string, count int, anchor string) {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil || c.Rules.Notifications != "urgent" {
		return
	}
	if _, ok := notify.Load(dir); !ok {
		return // the round's list says that no address is set
	}
	if err := notify.SendAnchored(ctx, dir, kind, count, anchor, time.Now().UTC(), nil); err != nil {
		fmt.Println("whitehat: the message to you was not sent:", err)
	}
}

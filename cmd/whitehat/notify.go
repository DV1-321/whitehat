package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/notify"
)

// cmdNotify is "whitehat notify": where whitehat sends a short message when
// it needs the owner urgently (see internal/notify). Without options it says
// how things stand.
func cmdNotify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notify", flag.ExitOnError)
	env := fs.String("env", "", "environment folder (required)")
	to := fs.String("to", "", "the address messages are posted to, for example the topic of your own ntfy: https://host/topic")
	label := fs.String("label", "", "with -to: your own short name for this computer, placed in each message (optional; without it a message says \"a computer\")")
	test := fs.Bool("test", false, "send a test message now")
	off := fs.Bool("off", false, "forget the address; nothing is sent after that")
	fs.Parse(args)
	if *env == "" {
		return fmt.Errorf("notify needs -env")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	allowed := c.Rules.Notifications == "urgent"
	switch {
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

// tellAway sends one message if the charter allows it and an address is set,
// and says on the terminal when it could not. It is what the round and the
// live watch call; the charter is read again each time.
func tellAway(ctx context.Context, dir, kind string, count int) {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil || c.Rules.Notifications != "urgent" {
		return
	}
	if _, ok := notify.Load(dir); !ok {
		return // the round's list says that no address is set
	}
	if err := notify.Send(ctx, dir, kind, count, time.Now().UTC(), nil); err != nil {
		fmt.Println("whitehat: the message to you was not sent:", err)
	}
}

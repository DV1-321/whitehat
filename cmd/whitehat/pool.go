package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/pool"
	"whitehat/internal/snapshot"
)

// builtinAccounts are account names every computer has. They are not private,
// and findings name them, so they stay in a shared title.
var builtinAccounts = map[string]bool{"administrator": true, "guest": true, "system": true, "root": true, "defaultaccount": true,
	"wdagutilityaccount": true, "local service": true, "network service": true, "nobody": true, "daemon": true}

// privateWords gathers what must not leave this network inside a shared
// text: the charter's host names and owner, and the computer and account
// names the inventories hold.
func privateWords(env string, c *charter.Charter, now time.Time) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		w = strings.TrimSpace(w)
		if k := strings.ToLower(w); len(w) >= 3 && !seen[k] && !builtinAccounts[k] {
			seen[k] = true
			out = append(out, w)
		}
	}
	for _, h := range c.Hosts {
		add(h.Name)
	}
	add(c.Owner)
	add(c.Environment)
	hist, _, _ := snapshot.LoadHistory(filepath.Join(env, "inventory"), now)
	for _, list := range hist {
		for _, s := range list {
			add(s.First("system_info")["hostname"])
			for _, row := range s.Rows("users") {
				add(row["username"])
			}
		}
	}
	return out
}

// cmdPool shares the owner's decisions, in general form, with people the
// owner trusts, through a folder that git carries (see internal/pool).
func cmdPool(args []string) error {
	usage := fmt.Errorf("usage: whitehat pool init|trust|preview|sync|status -env dir  (see: whitehat pool <word> -h)")
	if len(args) == 0 {
		return usage
	}
	sub := args[0]
	fs := flag.NewFlagSet("pool "+sub, flag.ExitOnError)
	env := fs.String("env", "", "environment folder (required)")
	name := fs.String("name", "", "init: your name in the group; trust: the member's name (lowercase letters, digits, dashes)")
	key := fs.String("key", "", "trust: the member's key, as their \"whitehat pool status\" prints it")
	forget := fs.Bool("forget", false, "trust: stop trusting -name and remove what was kept of theirs")
	repo := fs.String("repo", "", "sync: the shared folder, a clone of the group's private git repository")
	fs.Parse(args[1:])
	if *env == "" {
		return fmt.Errorf("pool %s needs -env", sub)
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	build := func(id *pool.Identity) (*pool.Bundle, error) {
		prof := pool.Profile{Whitehat: strings.TrimSuffix(Version, "-dev")}
		if local := fix.LocalHost(dir, c, now); local != "" {
			if snaps, _, _ := snapshot.LoadLatest(filepath.Join(dir, "inventory"), now); snaps[local] != nil {
				v := snaps[local].First("os_version")
				prof.OS = strings.ToLower(strings.TrimSpace(v["name"] + " " + v["version"]))
			}
		}
		return pool.Build(dir, id.Name, prof, privateWords(dir, c, now), now)
	}
	switch sub {
	case "init":
		id, err := pool.Init(dir, *name)
		if err != nil {
			return err
		}
		fmt.Printf("This environment is now the member %q. Its private key is in %s; it never leaves this folder.\n", id.Name, filepath.Join(dir, pool.Dir))
		fmt.Printf("Give the others this line, yourself (a call, a message you know is yours):\n  whitehat pool trust -env <their folder> -name %s -key %s\n", id.Name, id.Public)
		fmt.Println("Nothing is shared yet. See what would be: whitehat pool preview -env", *env)
		return nil
	case "trust":
		if *forget {
			ok, err := pool.Distrust(dir, *name)
			if err == nil && !ok {
				err = fmt.Errorf("%q is not a member you trust", *name)
			}
			if err == nil {
				fmt.Printf("%s is no longer trusted; what was kept of theirs is removed.\n", *name)
			}
			return err
		}
		if err := pool.Trust(dir, *name, *key); err != nil {
			return err
		}
		fmt.Printf("Bundles signed with that key now count as %s's. They inform you and the model; they decide nothing here.\n", *name)
		return nil
	case "preview":
		id, err := pool.LoadIdentity(dir)
		if err != nil {
			return fmt.Errorf("this environment is not a member yet; run: whitehat pool init -env %s -name <your name>", *env)
		}
		b, err := build(id)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(b, "", " ")
		out = []byte(strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(out)))
		fmt.Printf("%s\n\nThis is everything \"whitehat pool sync\" would write for others to read: %d decisions in general form.\n", out, len(b.Decisions))
		fmt.Println("Read the titles. whitehat takes out the host, account and owner names it knows, addresses and personal folders; a name it does not know would still be there.")
		if c.Rules.ShareDecisions != "pool" {
			fmt.Println("Sharing is off: the charter does not say \"| share_decisions | pool |\". Nothing leaves until it does and you run sync.")
		}
		return nil
	case "sync":
		if c.Rules.ShareDecisions != "pool" {
			return fmt.Errorf("the charter does not allow sharing. Add the row \"| share_decisions | pool |\" to the Rules table in CHARTER.md; \"whitehat pool preview\" shows what would be shared")
		}
		if *repo == "" {
			return fmt.Errorf("sync needs -repo <the shared folder>")
		}
		shared, err := filepath.Abs(*repo)
		if err != nil {
			return err
		}
		if st, err := os.Stat(shared); err != nil || !st.IsDir() {
			return fmt.Errorf("%s is not a folder; clone the group's repository there first", shared)
		}
		id, err := pool.LoadIdentity(dir)
		if err != nil {
			return fmt.Errorf("this environment is not a member yet; run: whitehat pool init -env %s -name <your name>", *env)
		}
		b, err := build(id)
		if err != nil {
			return err
		}
		if err := pool.Publish(shared, id, b); err != nil {
			return err
		}
		fmt.Printf("shared: %d decisions in general form, as %s\n", len(b.Decisions), id.Name)
		got, strangers := pool.Receive(dir, shared)
		for _, r := range got {
			if r.Problem != "" {
				fmt.Printf("%s: not taken: %s\n", r.Member, r.Problem)
			} else {
				fmt.Printf("%s: %d decisions taken\n", r.Member, r.Decisions)
			}
		}
		if strangers > 0 {
			fmt.Printf("%d other folders in the shared folder belong to names you have not trusted; they were not opened.\n", strangers)
		}
		return nil
	case "status":
		if id, err := pool.LoadIdentity(dir); err != nil {
			fmt.Println("This environment is not a member yet (whitehat pool init).")
		} else {
			fmt.Printf("You are %s. Your key, for the others: %s\n", id.Name, id.Public)
		}
		fmt.Printf("The charter says share_decisions: %s.\n", c.Rules.ShareDecisions)
		trusted := pool.Trusted(dir)
		if len(trusted) == 0 {
			fmt.Println("You trust no member yet (whitehat pool trust).")
		}
		kept := map[string]*pool.Bundle{}
		for _, b := range pool.Peers(dir) {
			kept[b.Member] = b
		}
		for n, k := range trusted {
			if b := kept[n]; b != nil {
				fmt.Printf("  %s (key %s...): %d decisions, shared %s\n", n, k[:12], len(b.Decisions), b.At.Format("2006-01-02"))
			} else {
				fmt.Printf("  %s (key %s...): nothing received yet\n", n, k[:12])
			}
		}
		return nil
	}
	return usage
}

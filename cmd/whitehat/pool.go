package main

import (
	"context"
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
	"whitehat/internal/wording"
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
		if i := strings.Index(h.SSH, "@"); i > 0 {
			add(h.SSH[:i])
			add(h.SSH[i+1:])
		}
	}
	for _, j := range c.Jewels {
		add(j.ID)
		add(j.Target)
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

// poolBundle builds what this environment would share, as member id.
func poolBundle(dir string, c *charter.Charter, id *pool.Identity, now time.Time) (*pool.Bundle, []pool.Kept, error) {
	prof := pool.Profile{Whitehat: strings.TrimSuffix(Version, "-dev")}
	if local := fix.LocalHost(dir, c, now); local != "" {
		if snaps, _, _ := snapshot.LoadLatest(filepath.Join(dir, "inventory"), now); snaps[local] != nil {
			v := snaps[local].First("os_version")
			prof.OS = strings.ToLower(strings.TrimSpace(v["name"] + " " + v["version"]))
		}
	}
	return pool.Build(dir, id.Name, prof, pool.Words(c), privateWords(dir, c, now), now)
}

// cmdPool shares the owner's decisions, in general form, with people the
// owner trusts, through a folder that git carries (see internal/pool).
func cmdPool(args []string) error {
	usage := fmt.Errorf("usage: whitehat pool join|preview|trust|hold|sync|status -env dir  (see: whitehat pool <word> -h; docs/POOL.md)")
	if len(args) == 0 {
		return usage
	}
	sub := args[0]
	fs := flag.NewFlagSet("pool "+sub, flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	name := fs.String("name", "", "init: your name in the group; trust: the member's name (lowercase letters, digits, dashes)")
	key := fs.String("key", "", "trust: the member's whole key, as their \"whitehat pool status\" prints it (instead of -code)")
	code := fs.String("code", "", "trust: the member's code, which they read to you from their \"whitehat pool status\"")
	kind := fs.String("kind", "", "hold: the kind of finding to hold back from sharing, as preview shows it")
	release := fs.Bool("release", false, "hold: share that kind again")
	forget := fs.Bool("forget", false, "trust: stop trusting -name and remove what was kept of theirs")
	repo := fs.String("repo", "", "the shared folder, a clone of the group's private git repository (remembered after join)")
	url := fs.String("url", "", "join: the address of the group's private git repository; whitehat has git fetch it into the environment folder")
	withGit := fs.Bool("git", false, "sync: also have git fetch the others' files before, and send yours after")
	parse(fs, args[1:])
	if *env == "" {
		return fmt.Errorf("pool %s needs -env", sub)
	}
	ctx := context.Background()
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	// The shared folder: the one given, or the one join remembered.
	sharedDir := func() (string, error) {
		r := *repo
		if r == "" {
			r = pool.Repo(dir)
		}
		if r == "" {
			return "", fmt.Errorf("pool %s needs -repo <the shared folder>, a clone of the group's private git repository", sub)
		}
		shared, err := filepath.Abs(r)
		if err != nil {
			return "", err
		}
		if st, err := os.Stat(shared); err != nil || !st.IsDir() {
			return "", fmt.Errorf("%s is not a folder; clone the group's repository there first", shared)
		}
		return shared, nil
	}
	offers := func(shared string) {
		for _, o := range pool.Offers(dir, shared) {
			if o.Code == "" {
				fmt.Printf("  %s is in the shared folder without a key yet.\n", o.Name)
				continue
			}
			// The code is not printed here: it has to come from the person.
			fmt.Printf("  %s is in the shared folder and not trusted by you. Ask them for their code, then:\n    whitehat pool trust -env %s -name %s -code <the code they tell you>\n", o.Name, wording.Arg(*env), o.Name)
		}
	}
	table := func(b *pool.Bundle, kept []pool.Kept) {
		osName := b.Profile.OS
		if osName == "" {
			osName = "not known yet"
		}
		fmt.Printf("What others would read from you: %d decisions, the whitehat version (%s) and the operating system (%s).\n", len(b.Decisions), b.Profile.Whitehat, osName)
		for _, d := range b.Decisions {
			fmt.Printf("  %-10s %-34s %s\n", d.Verdict, d.Kind, d.Title)
		}
		for _, k := range kept {
			fmt.Printf("  stays here %-34s %s\n", k.Kind, k.Why)
		}
		fmt.Println("No host, account, address, folder, note or inventory row is in it. Read the titles: a name whitehat does not know would still be there.")
		fmt.Printf("To keep one back: whitehat pool hold -env %s -kind <kind>\n", wording.Arg(*env))
	}
	build := func(id *pool.Identity) (*pool.Bundle, []pool.Kept, error) {
		return poolBundle(dir, c, id, now)
	}
	sync := func(id *pool.Identity, shared string) error {
		b, _, err := build(id)
		if err != nil {
			return err
		}
		if err := pool.Prepare(shared); err != nil {
			return err
		}
		if err := pool.Publish(shared, id, b); err != nil {
			return err
		}
		fmt.Printf("shared: %d decisions in general form, as %s\n", len(b.Decisions), id.Name)
		got, _ := pool.Receive(dir, shared)
		for _, r := range got {
			if r.Problem != "" {
				fmt.Printf("%s: not taken: %s\n", r.Member, r.Problem)
			} else {
				fmt.Printf("%s: %d decisions taken\n", r.Member, r.Decisions)
			}
		}
		offers(shared)
		return nil
	}
	// gitSync is sync with git fetching before and sending after.
	gitSync := func(id *pool.Identity, shared string) error {
		if !pool.IsClone(shared) {
			return fmt.Errorf("%s is not a clone of a git repository, so there is nothing for git to fetch or send", shared)
		}
		if err := pool.Pull(ctx, shared); err != nil {
			return fmt.Errorf("%v. Nothing was shared", err)
		}
		if err := sync(id, shared); err != nil {
			return err
		}
		sent, err := pool.Send(ctx, shared)
		if err != nil {
			return err
		}
		if sent {
			fmt.Println("sent.")
		} else {
			fmt.Println("nothing new to send.")
		}
		return nil
	}
	switch sub {
	case "join":
		// One command for a new member: a name and key if there is none, the
		// shared folder remembered, what would be shared shown, and the steps
		// that are left. It shares nothing unless the charter already allows it.
		if *url != "" && *repo == "" {
			dest := filepath.Join(dir, pool.Dir, pool.RepoDir)
			if err := pool.Clone(ctx, *url, dest); err != nil {
				return err
			}
			*repo, *withGit = dest, true
		}
		shared, err := sharedDir()
		if err != nil {
			return err
		}
		id, err := pool.LoadIdentity(dir)
		if err != nil {
			if *name == "" {
				return fmt.Errorf("join needs -name <your name in the group> (lowercase letters, digits, dashes)")
			}
			if id, err = pool.Init(dir, *name); err != nil {
				return err
			}
			fmt.Printf("You are now the member %q. Your private key is in %s and never leaves this folder.\n", id.Name, filepath.Join(dir, pool.Dir))
		} else if *name != "" && *name != id.Name {
			return fmt.Errorf("this environment is already the member %q", id.Name)
		}
		if err := pool.SetRepo(dir, shared); err != nil {
			return err
		}
		b, kept, err := build(id)
		if err != nil {
			return err
		}
		fmt.Println()
		table(b, kept)
		fmt.Printf("\nYour code, for the others to check your key: %s\n", pool.Code(id.Public))
		fmt.Println("Tell it to them yourself (a call, a message you know is yours). They do the same for you.")
		if c.Rules.ShareDecisions != "pool" {
			fmt.Printf("\nNothing has left this computer. Sharing is off until you switch it on: tick \"Share my decisions\" under Settings on the page (whitehat ui), or add this row to the Rules table in %s:\n  | share_decisions | pool |\n", filepath.Join(dir, "CHARTER.md"))
			offers(shared)
			return nil
		}
		fmt.Println()
		if *withGit {
			return gitSync(id, shared)
		}
		if err := sync(id, shared); err != nil {
			return err
		}
		fmt.Println("Written to the shared folder. git sends it: \"whitehat pool sync -git\", the Settings page, or scripts/Schedule-Pool.ps1 every day.")
		return nil
	case "hold":
		if err := pool.Hold(dir, *kind, !*release); err != nil {
			return err
		}
		if *release {
			fmt.Printf("%s is shared again from the next sync.\n", *kind)
		} else {
			fmt.Printf("%s stays here from the next sync. Copies others already fetched are not taken back.\n", *kind)
		}
		return nil
	case "init":
		id, err := pool.Init(dir, *name)
		if err != nil {
			return err
		}
		fmt.Printf("This environment is now the member %q. Its private key is in %s; it never leaves this folder.\n", id.Name, filepath.Join(dir, pool.Dir))
		fmt.Printf("Your code, for the others to check your key: %s\nTell it to them yourself (a call, a message you know is yours).\n", pool.Code(id.Public))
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
		if *code != "" {
			shared, err := sharedDir()
			if err != nil {
				return err
			}
			if err := pool.TrustByCode(dir, shared, *name, *code); err != nil {
				return err
			}
		} else if err := pool.Trust(dir, *name, *key); err != nil {
			return err
		}
		fmt.Printf("Bundles signed with that key now count as %s's. They inform you and the model; they decide nothing here.\n", *name)
		return nil
	case "preview":
		id, err := pool.LoadIdentity(dir)
		if err != nil {
			return fmt.Errorf("this environment is not a member yet; run: whitehat pool init -env %s -name <your name>", wording.Arg(*env))
		}
		b, kept, err := build(id)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(b, "", " ")
		out = []byte(strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(out)))
		fmt.Printf("%s\n\nThis is everything \"whitehat pool sync\" would write for others to read: %d decisions in general form.\n", out, len(b.Decisions))
		table(b, kept)
		if c.Rules.ShareDecisions != "pool" {
			fmt.Println("Sharing is off: the charter does not say \"| share_decisions | pool |\". Nothing leaves until it does and you run sync.")
		}
		return nil
	case "sync":
		if c.Rules.ShareDecisions != "pool" {
			return fmt.Errorf("sharing is off. Switch it on under Settings on the page (whitehat ui), or add the row \"| share_decisions | pool |\" to the Rules table in CHARTER.md; \"whitehat pool preview\" shows what would be shared")
		}
		shared, err := sharedDir()
		if err != nil {
			return err
		}
		id, err := pool.LoadIdentity(dir)
		if err != nil {
			return fmt.Errorf("this environment is not a member yet; run: whitehat pool join -env %s -repo <the shared folder> -name <your name>", wording.Arg(*env))
		}
		if *withGit {
			return gitSync(id, shared)
		}
		return sync(id, shared)
	case "status":
		if id, err := pool.LoadIdentity(dir); err != nil {
			fmt.Println("This environment is not a member yet (whitehat pool init).")
		} else {
			fmt.Printf("You are %s. Your code, for the others: %s\n(your whole key: %s)\n", id.Name, pool.Code(id.Public), id.Public)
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
				fmt.Printf("  %s (key %s...): %d decisions, shared %s\n", n, k[:12], len(b.Decisions), b.At.Local().Format("2006-01-02"))
			} else {
				fmt.Printf("  %s (key %s...): nothing received yet\n", n, k[:12])
			}
		}
		if shared, err := sharedDir(); err == nil {
			offers(shared)
		}
		if held := pool.Held(dir); len(held) > 0 {
			fmt.Printf("You hold %d kinds back from sharing (whitehat pool hold -release shares one again).\n", len(held))
		}
		return nil
	}
	return usage
}

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/llm"
	"whitehat/internal/rules"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

var ruleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)

// inventoryTables lists the tables of a snapshot with the columns their rows
// have, for a model that drafts a check. Only names are handed over, never a
// row: a draft is about the shape of an inventory, not what is in it.
func inventoryTables(s *snapshot.Snapshot) map[string][]string {
	out := map[string][]string{}
	for name := range s.Tables {
		if !ruleNameRe.MatchString(name) || !s.Has(name) || len(out) >= 80 {
			continue
		}
		cols := map[string]bool{}
		for i, row := range s.Rows(name) {
			if i >= 50 {
				break
			}
			for c := range row {
				if ruleNameRe.MatchString(c) {
					cols[c] = true
				}
			}
		}
		if len(cols) == 0 {
			continue
		}
		list := make([]string, 0, len(cols))
		for c := range cols {
			list = append(list, c)
		}
		sort.Strings(list)
		if len(list) > 30 {
			list = list[:30]
		}
		out[name] = list
	}
	return out
}

// draftRule has the local model draft one check about the host's inventory
// and stores it as a draft. It returns the draft and the hash the owner
// approves it by. Nothing is checked by a draft.
func draftRule(ctx context.Context, env string, opt llm.Options, host, about, from string, now time.Time) (rules.Rule, string, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return rules.Rule{}, "", err
	}
	if _, ok := c.Host(host); !ok {
		return rules.Rule{}, "", fmt.Errorf("%q is not a host of the charter", host)
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	s := snaps[host]
	if s == nil {
		return rules.Rule{}, "", fmt.Errorf("no inventory of %s has been collected, so there are no tables to write a check for", host)
	}
	tables := inventoryTables(s)
	platform := s.Platform
	if platform == "darwin" {
		platform = "macos"
	}
	d, err := llm.DraftRule(ctx, opt, about, platform+"|any", tables, rules.Ops)
	if err != nil {
		return rules.Rule{}, "", err
	}
	if strings.TrimSpace(d.ID) == "" {
		return rules.Rule{}, "", fmt.Errorf("the model wrote no check: it says none over one table fits (%s)", feeds.Clean(llm.Clip(d.Why, 300)))
	}
	r := rules.Rule{ID: d.ID, Title: d.Title, Why: d.Why, Todo: d.Todo, Severity: d.Severity, OS: d.OS, Table: d.Table, When: d.When, Show: d.Show,
		Author: "model " + opt.Model, From: from}
	for _, m := range d.Match {
		r.Match = append(r.Match, rules.Cond{Column: m.Column, Op: m.Op, Value: m.Value})
	}
	if err := r.Normalize(); err != nil {
		return rules.Rule{}, "", fmt.Errorf("the model's draft is not a valid check and was not kept: %v", err)
	}
	// A model that names a table or column the inventory does not have has
	// made it up; such a check would silently never match.
	cols, ok := tables[r.Table]
	if !ok {
		return rules.Rule{}, "", fmt.Errorf("the model's draft names the table %q, which the inventory of %s does not have; it was not kept", r.Table, host)
	}
	has := map[string]bool{}
	for _, c := range cols {
		has[c] = true
	}
	for _, m := range r.Match {
		if !has[m.Column] {
			return rules.Rule{}, "", fmt.Errorf("the model's draft compares the column %q, which the table %s does not have; it was not kept", m.Column, r.Table)
		}
	}
	var show []string
	for _, c := range r.Show {
		if has[c] {
			show = append(show, c)
		}
	}
	r.Show = show
	base := r.ID
	for i := 2; ; i++ {
		sum, err := rules.SaveDraft(env, r, now)
		if err == nil {
			return r, sum, nil
		}
		if !strings.Contains(err.Error(), "already a check or a draft") || i > 6 || len(base) > 37 {
			return rules.Rule{}, "", err
		}
		r.ID = fmt.Sprintf("%s-%d", base, i)
	}
}

// cmdRules is "whitehat rules": the checks the owner added to whitehat's own
// (see internal/rules).
func cmdRules(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	list := fs.Bool("list", false, "list the checks you approved and the drafts that wait for you")
	show := fs.String("show", "", "show one check or draft in full: what it compares, the finding it would raise, and what it would raise on the inventories collected so far")
	approve := fs.String("approve", "", "turn this draft into a check; needs -sha with the hash -show printed")
	sha := fs.String("sha", "", "with -approve: the hash of the draft as you read it")
	remove := fs.String("remove", "", "delete this check or draft")
	draft := fs.Bool("draft", false, "have the local model draft a check; needs -model, and -about or -key")
	about := fs.String("about", "", "with -draft: what the check should catch, in your own words; needs -host")
	key := fs.String("key", "", "with -draft: a finding of the newest assessment; the draft is a check that would catch the same thing again, on any host")
	host := fs.String("host", "", "with -draft -about: the host whose inventory the check is written for")
	add := fs.String("add", "", "store a check you wrote yourself (a JSON file) as a draft; you still approve it with -approve")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the local model that drafts")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("rules needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	shown := func(r rules.Rule, sum string, isDraft bool) {
		snaps, _, _ := snapshot.LoadLatest(filepath.Join(dir, "inventory"), now)
		for _, l := range strings.Split(rules.Describe(r, snaps), "\n") {
			fmt.Println(feeds.Clean(l)) // rows of an inventory are in it
		}
		if isDraft {
			fmt.Printf("\nThis is a draft: it checks nothing. If it says what you want, approve exactly this text with:\n  whitehat rules -env %s -approve %s -sha %s\nTo drop it: whitehat rules -env %s -remove %s\n", wording.Arg(*env), r.ID, sum, wording.Arg(*env), r.ID)
		}
	}
	switch {
	case *draft:
		if *model == "" {
			return fmt.Errorf("-draft needs -model (or WHITEHAT_MODEL): the local model that writes the draft")
		}
		text, from, h := *about, "your words: "+*about, strings.ToLower(*host)
		switch {
		case *key != "":
			findings, err := fix.Latest(dir)
			if err != nil {
				return err
			}
			found := false
			for _, f := range findings {
				if f.Key == *key {
					found, h, from = true, f.Host, "the finding "+f.Key
					text = "Write a check that would catch the same kind of thing again, on any host of this kind.\nFinding: " + f.Title + "\nDetail: " + f.Detail
				}
			}
			if !found {
				return fmt.Errorf("the newest assessment has no finding %q", *key)
			}
		case *about == "" || h == "":
			return fmt.Errorf("-draft needs -key <finding>, or -about \"what to catch\" with -host <name>")
		}
		fmt.Fprintf(os.Stderr, "asking %s to draft a check from the tables of %s's inventory (only table and column names are shown to it)...\n", *model, h)
		r, sum, err := draftRule(ctx, dir, modelIn(dir, *ollama, *model), h, text, from, now)
		if err != nil {
			return err
		}
		shown(r, sum, true)
		return nil
	case *add != "":
		b, err := os.ReadFile(*add)
		if err != nil {
			return err
		}
		var r rules.Rule
		if err := llm.ParseObject(string(b), &r); err != nil {
			return fmt.Errorf("%s is not one JSON object in the form of a check (see docs/RULES.md)", *add)
		}
		r.Author, r.From = "you", ""
		if _, err := rules.SaveDraft(dir, r, now); err != nil {
			return err
		}
		saved, sum, err := rules.Draft(dir, r.ID)
		if err != nil {
			return err
		}
		shown(saved, sum, true)
		return nil
	case *approve != "":
		r, err := rules.Approve(dir, *approve, strings.ToLower(strings.TrimSpace(*sha)), now)
		if err != nil {
			return err
		}
		fmt.Printf("Approved: %s is a check now. It runs with every assessment from the next one on, and only ever adds a finding.\nTo take it out again: whitehat rules -env %s -remove %s\n", r.ID, wording.Arg(*env), r.ID)
		return nil
	case *remove != "":
		what, err := rules.Remove(dir, *remove)
		if err != nil {
			return err
		}
		fmt.Printf("Removed the %s %s.\n", what, *remove)
		return nil
	case *show != "":
		if r, sum, err := rules.Draft(dir, *show); err == nil {
			shown(r, sum, true)
			return nil
		}
		for _, r := range rules.Load(dir) {
			if r.ID == *show {
				shown(r, "", false)
				fmt.Printf("\nYou approved this check on %s.\n", r.Approved.Local().Format("2006-01-02"))
				return nil
			}
		}
		return fmt.Errorf("there is no check or draft called %q", *show)
	}
	_ = list
	approved, drafts := rules.Load(dir), rules.Drafts(dir)
	if len(approved)+len(drafts) == 0 {
		fmt.Println("No added checks. whitehat's own checks are built in; this is for one more of your own.\nHave the local model draft one: whitehat rules -env <folder> -draft -key <finding> -model <name>\nOr write one yourself: see docs/RULES.md")
		return nil
	}
	if len(approved) > 0 {
		fmt.Println("Checks you approved (they run with every assessment):")
		for _, r := range approved {
			fmt.Printf("  %-28s %s\n      %s\n", r.ID, feeds.Clean(r.Title), feeds.Clean(r.Says()))
		}
	}
	if len(drafts) > 0 {
		fmt.Println("Drafts waiting for you (they check nothing):")
		for _, r := range drafts {
			fmt.Printf("  %-28s %s  (by %s)\n      read it: whitehat rules -env %s -show %s\n", r.ID, feeds.Clean(r.Title), feeds.Clean(r.Author), wording.Arg(*env), r.ID)
		}
	}
	return nil
}

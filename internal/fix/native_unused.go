package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/admins"
	"whitehat/internal/charter"
	"whitehat/internal/contain"
)

// The fixes of what nobody uses (internal/assess, unused.go): closing a port
// that no other computer connected to for 30 days, at this computer's
// firewall, and taking an administrator account nobody used out of the
// administrators group. Both are undone with Undo. Closing a port the
// charter may let whitehat do by itself (unused_ports: close); changing who
// is an administrator always waits for a person's press.

// What they call; tests put their own here.
var (
	portClose    = contain.ClosePort
	portOpen     = contain.OpenPort
	portsClosed  = contain.ClosedPorts
	adminMembers = admins.Members
	adminRemove  = admins.Remove
	adminAdd     = admins.Add
	// whoRuns names the accounts this whitehat runs for: the one it runs as,
	// and on Linux and macOS the person who started it with sudo.
	whoRuns = func() []string {
		var out []string
		if u, err := user.Current(); err == nil {
			out = append(out, bareName(u.Username))
		}
		if s := os.Getenv("SUDO_USER"); s != "" {
			out = append(out, bareName(s))
		}
		return out
	}
)

// reachPorts are the ports people use to reach a computer from another one
// and work on it: SSH, Remote Desktop, VNC and Windows remote management.
// whitehat never closes one of them by itself, even unused, since that could
// leave a computer without a screen out of reach; a press of Fix this still
// does.
var reachPorts = map[int]bool{22: true, 3389: true, 5900: true, 5985: true, 5986: true}

// portTargetRe is a port as the fix names it: tcp/N.
var portTargetRe = regexp.MustCompile(`^tcp/([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$`)

func init() {
	Natives = append(Natives, Native{
		ID:      "port-close",
		Title:   "Close %s to other computers at this computer's firewall",
		Does:    "It adds one firewall rule of whitehat's own that turns away new connections from other computers to that port. Programs on this computer can still use it, the program behind it keeps running, and nothing else changes. Undo removes the rule.",
		Valid:   portTargetRe,
		Minutes: 2,
		OS:      []string{"windows", "linux"},
		First:   "its fix changes what other computers may reach on this one, so whitehat shows it first: press Fix this on the finding (with the charter row unused_ports: close, whitehat closes such ports by itself)",
		Allowed: func(env string, _ *charter.Charter) string { return sealProblem(env) },
		Alone: func(c *charter.Charter, target string) bool {
			return c.Rules.ClosesUnused() && !reachPorts[targetPort(target)]
		},
		Check: func(ctx context.Context, env string, c *charter.Charter, target string) (string, string) {
			port := targetPort(target)
			if h := LocalHost(env, c, time.Now().UTC()); h != "" {
				if _, ok := c.Expected(h, port, "tcp"); ok {
					return "skip", fmt.Sprintf("the charter expects port %d on %s, so whitehat leaves it open", port, h)
				}
			}
			closed, err := portsClosed(ctx)
			if err != nil {
				return "bad", "whether it is closed could not be read: " + err.Error()
			}
			if slices.Contains(closed, port) {
				return "ok", fmt.Sprintf("port %d is closed to other computers already", port)
			}
			return "bad", fmt.Sprintf("port %d is open to other computers", port)
		},
		Fix: func(ctx context.Context, env string, _ *charter.Charter, target string, now time.Time) (string, string, error) {
			port := targetPort(target)
			if _, err := portClose(ctx, port); err != nil {
				if errors.Is(err, contain.ErrPortsManual) {
					return "", "", err
				}
				return "", "", fmt.Errorf("the firewall did not take the rule: %w", err)
			}
			writeEvidence(env, "ports", map[string]string{"action": "close", "port": strconv.Itoa(port), "rule": contain.PortRuleName(port)}, now)
			return "open", "closed to other computers; programs on this computer can still use it", nil
		},
		Undo: func(ctx context.Context, env, target, _ string, now time.Time) error {
			port := targetPort(target)
			if port == 0 {
				return fmt.Errorf("%q does not name a port", target)
			}
			if err := portOpen(ctx, port); err != nil {
				return err
			}
			writeEvidence(env, "ports", map[string]string{"action": "open", "port": strconv.Itoa(port), "rule": contain.PortRuleName(port)}, now)
			return nil
		},
	}, Native{
		ID:      "admin-remove",
		Title:   "Take %s out of the administrators of this computer",
		Does:    "It takes that one account out of the administrators group, so it can no longer change the computer's settings or install programs for everyone. The account itself, its files and its password stay as they are. Undo puts it back in the group.",
		Valid:   admins.NameRe,
		Minutes: 2,
		OS:      []string{"windows", "linux", "darwin"},
		First:   "its fix changes who may administer this computer, so whitehat shows it first: press Fix this on the finding",
		Allowed: func(env string, _ *charter.Charter) string { return sealProblem(env) },
		Check: func(ctx context.Context, _ string, _ *charter.Charter, target string) (string, string) {
			list, err := adminMembers(ctx)
			if err != nil {
				return "skip", "the administrators could not be read: " + err.Error()
			}
			return adminCheck(list, target, whoRuns())
		},
		Fix: func(ctx context.Context, env string, _ *charter.Charter, target string, now time.Time) (string, string, error) {
			list, err := adminMembers(ctx)
			if err != nil {
				return "", "", err
			}
			if state, why := adminCheck(list, target, whoRuns()); state != "bad" {
				return "", "", errors.New(why)
			}
			var groups []string
			for _, m := range list {
				if strings.EqualFold(m.Name, target) && !slices.Contains(groups, m.Group) {
					groups = append(groups, m.Group)
				}
			}
			var done []string
			for _, g := range groups {
				if err := adminRemove(ctx, g, target); err != nil {
					return strings.Join(done, ","), "", fmt.Errorf("it could not be taken out of %s: %w", g, err)
				}
				done = append(done, g)
			}
			writeEvidence(env, "admins", map[string]string{"action": "remove", "account": target, "groups": strings.Join(done, ",")}, now)
			return strings.Join(done, ","), "no longer an administrator; the account itself is unchanged", nil
		},
		Undo: func(ctx context.Context, env, target, was string, now time.Time) error {
			if was == "" {
				return fmt.Errorf("the log does not say which group %s was in, so it cannot be put back", target)
			}
			for _, g := range strings.Split(was, ",") {
				if err := adminAdd(ctx, g, target); err != nil {
					return fmt.Errorf("it could not be put back in %s: %w", g, err)
				}
			}
			writeEvidence(env, "admins", map[string]string{"action": "add", "account": target, "groups": was}, now)
			return nil
		},
	})
}

// adminCheck says whether whitehat may take target out of the administrators
// groups listed: never the built-in Administrator or root, never the account
// it runs for, and never the last other administrator that is a local,
// enabled account.
func adminCheck(list []admins.Member, target string, running []string) (state, detail string) {
	found, builtin := false, false
	others := map[string]bool{}
	for _, m := range list {
		switch {
		case strings.EqualFold(m.Name, target):
			found, builtin = true, builtin || m.Builtin
		case m.Local && m.Enabled && !m.Builtin:
			others[strings.ToLower(m.Name)] = true
		}
	}
	switch {
	case !found:
		return "ok", target + " is not an administrator"
	case builtin:
		return "skip", "whitehat never changes the built-in Administrator or root account"
	}
	for _, r := range running {
		if strings.EqualFold(r, target) {
			return "skip", target + " is the account whitehat runs for now, and whitehat never takes that one's rights away"
		}
	}
	if len(others) == 0 {
		return "skip", "no other administrator account would be left, and whitehat never leaves the computer without one"
	}
	return "bad", target + " is an administrator"
}

// targetPort reads tcp/N.
func targetPort(target string) int {
	if !portTargetRe.MatchString(target) {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(target, "tcp/"))
	return n
}

// bareName drops a computer or domain name: COMPUTER\name is name.
func bareName(s string) string {
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		return s[i+1:]
	}
	return s
}

// osFamily is the system a charter's os column names: windows, linux or
// darwin, or "" for the others.
func osFamily(os string) string {
	switch os {
	case "windows":
		return "windows"
	case "linux", "debian", "ubuntu", "proxmox":
		return "linux"
	case "macos":
		return "darwin"
	}
	return ""
}

// nativeOn says whether every step is a native fix that works on the host's
// system.
func (p *Plan) nativeOn() bool {
	fam := osFamily(p.Host.OS)
	for _, s := range p.Steps {
		n, ok := NativeByID(s.Kind)
		if !ok || fam == "" || !slices.Contains(n.OS, fam) {
			return false
		}
	}
	return len(p.Steps) > 0
}

// MayAlone says whether the charter lets whitehat apply every step of the
// plan by itself, without a press (Native.Alone).
func (p *Plan) MayAlone() bool {
	for _, s := range p.Steps {
		n, ok := NativeByID(s.Kind)
		if !ok || n.Alone == nil || !n.Alone(p.Charter, s.Target) {
			return false
		}
	}
	return len(p.Steps) > 0 && p.Blocked == "" && p.Local
}

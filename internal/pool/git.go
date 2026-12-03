package pool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// git carries the shared folder. whitehat starts the git that is installed,
// with a fixed list of arguments, and git uses the person's own access: no
// credential is held, asked for or read here. A git that would ask a question
// in a terminal fails instead of waiting.

// RepoDir is where "join -url" clones the group's repository, inside Dir.
const RepoDir = "repo"

// urlRe allows the two ways a private repository is reached, and nothing
// that git would run as a program (ext::, a leading dash) or read from this
// disk.
var urlRe = regexp.MustCompile(`^(https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._~/-]+|ssh://([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._~/-]+|[A-Za-z0-9._-]+@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~/-]+)$`)

// ValidURL reports whether s is an address ValidURL's caller may hand to git:
// https://host/path, ssh://[user@]host/path or user@host:path.
func ValidURL(s string) bool {
	return len(s) <= 300 && urlRe.MatchString(s) && !strings.Contains(s, "..")
}

// RunGit can be replaced in tests.
var RunGit = func(ctx context.Context, dir string, args ...string) (string, error) {
	path, err := exec.LookPath("git")
	if err != nil {
		return "", errors.New("git is not installed, or not on the PATH")
	}
	// Links stay text, so a repository cannot make a write land elsewhere.
	cmd := exec.CommandContext(ctx, path, append([]string{"-c", "core.symlinks=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func git(ctx context.Context, what, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out, err := RunGit(ctx, dir, args...)
	if err != nil {
		if out != "" {
			return out, fmt.Errorf("%s did not work: %s", what, clip(out, 400))
		}
		return out, fmt.Errorf("%s did not work: %v", what, err)
	}
	return out, nil
}

// IsClone reports whether dir is the top of a git clone.
func IsClone(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

// Clone fetches the group's repository into dest. A dest that is a clone
// already is left as it is.
func Clone(ctx context.Context, url, dest string) error {
	if IsClone(dest) {
		return nil
	}
	if !ValidURL(url) {
		return errors.New("that is not a repository address whitehat accepts: use https://host/path, ssh://host/path or user@host:path")
	}
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s exists and is not a clone of a repository", dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	_, err := git(ctx, "fetching the group's repository", filepath.Dir(dest), "clone", "--quiet", "--", url, dest)
	return err
}

// Pull fetches what the others shared. A repository nobody has written to
// yet has nothing to fetch.
func Pull(ctx context.Context, shared string) error {
	heads, err := git(ctx, "reaching the group's repository", shared, "ls-remote", "--heads", "origin")
	if err != nil {
		return err
	}
	if heads == "" {
		return nil
	}
	_, err = git(ctx, "fetching what the others shared", shared, "pull", "--quiet", "--rebase")
	return err
}

// Send commits what whitehat wrote in the shared folder and pushes it. The
// commit carries no name or mail address of the person; the service that
// hosts the repository still knows which account pushed.
func Send(ctx context.Context, shared string) (sent bool, err error) {
	if _, err := git(ctx, "git add", shared, "add", "--", membersDir, ".gitattributes", "README.md"); err != nil {
		return false, err
	}
	if _, err := RunGit(ctx, shared, "diff", "--cached", "--quiet"); err != nil {
		if _, err := git(ctx, "git commit", shared, "-c", "user.name=whitehat", "-c", "user.email=whitehat@pool.invalid", "commit", "--quiet", "-m", "whitehat pool sync"); err != nil {
			return false, err
		}
	}
	// Nothing to push when there is no commit, or the remote has this one. A
	// commit an earlier push could not send goes out now.
	head, err := RunGit(ctx, shared, "rev-parse", "HEAD")
	if err != nil {
		return false, nil
	}
	if up, err := RunGit(ctx, shared, "rev-parse", "@{u}"); err == nil && up == head {
		return false, nil
	}
	if _, err := git(ctx, "sending your bundle", shared, "push", "--quiet", "-u", "origin", "HEAD"); err != nil {
		return false, fmt.Errorf("%v. Your bundle is written and committed here, and is sent with the next sync", err)
	}
	return true, nil
}

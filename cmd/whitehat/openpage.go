package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

// Somebody who closed the browser's tab presses the shield again, and the page
// is often still being served then. That press shows the same page once more.
// A second page would have another address: the browser has no passphrase saved
// for it, and its sign-in would warn that another program has the old address,
// when that program is whitehat itself.
//
// So a page that is open tells its address, with its key, to whoever connects
// to a local socket in the account's own cache folder. Of the other accounts
// only administrators can put a file there or connect to one, and a program of
// the same account can read the key on the page's window as it is. With
// administrator rights, and as root, a page neither answers nor asks: the
// folder is the account's, which could lead it elsewhere with a link.

// What these ask of the computer; a test puts its own here.
var (
	cacheDir = os.UserCacheDir
	showPage = openInBrowser
	// sayEvery is how often a page looks whether the one that answers for the
	// same environment has ended.
	sayEvery = 2 * time.Second
)

// pageSocket is where this program's open page for the environment dir answers,
// or "" when this account has no folder for it that is only its own. Another
// copy of whitehat, such as one that was tried from its download, answers
// elsewhere: an update does not reach its page, so the shield of the installed
// whitehat must not lead there.
func pageSocket(dir string) string {
	if elevated() {
		return ""
	}
	cache, err := cacheDir()
	if err != nil {
		return ""
	}
	exe, err := ownFile()
	if err != nil {
		return ""
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return ""
	}
	of := exe + "\n" + dir
	if runtime.GOOS == "windows" {
		of = strings.ToLower(of)
	}
	home := filepath.Join(cache, "whitehat")
	if runtime.GOOS != "windows" {
		st, err := os.Lstat(home)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
			return ""
		}
		if uid, ok := safefile.Owner(home); !ok || uid != os.Getuid() {
			return ""
		}
	}
	sum := sha256.Sum256([]byte(of))
	return filepath.Join(home, "page-"+hex.EncodeToString(sum[:8])+".sock")
}

// alreadyOpen is the address of the page that is open for the environment dir,
// or "" when there is none. With a port given, only a page on that port counts.
func alreadyOpen(dir string, port int) string {
	path := pageSocket(dir)
	if path == "" {
		return ""
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 256)).ReadString('\n')
	m := pageAddrRe.FindStringSubmatch(line)
	if err != nil || m == nil {
		return ""
	}
	if port != 0 && !strings.HasPrefix(m[1], "http://localhost:"+strconv.Itoa(port)+"/") {
		return ""
	}
	return m[1]
}

// sayWhere answers for the page at addr until ctx ends. While another page of
// the same environment answers, it waits for that one to end: an update hands
// the page over from one program to the next like that.
func sayWhere(ctx context.Context, dir, addr string) {
	if cache, err := cacheDir(); err != nil || elevated() || safefile.MkdirAll(filepath.Join(cache, "whitehat"), 0o750) != nil {
		return
	}
	path := pageSocket(dir)
	if path == "" {
		return
	}
	ln, err := net.Listen("unix", path)
	for tries := 0; err != nil; ln, err = net.Listen("unix", path) {
		tries++
		if alreadyOpen(dir, 0) != "" {
			tries = 0
		} else if tries > 5 {
			return // this computer has no such sockets
		} else if gone := os.Remove(path); tries == 1 && (gone == nil || errors.Is(gone, os.ErrNotExist)) {
			// Left by a page that was ended before it could tidy up, or by
			// one that tidied up at this very moment.
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sayEvery):
		}
	}
	defer ln.Close()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	if runtime.GOOS != "windows" && os.Chmod(path, 0o600) != nil {
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, addr+"\n")
		c.Close()
	}
}

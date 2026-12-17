package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/snapshot"
)

// The pod that reads a cluster may write into one folder of the environment
// and no other: K8sInbox. It cannot write into inventory/, so it cannot file
// an inventory under the name of a computer. ImportK8s, which runs outside the
// cluster, takes from that folder only what is a cluster's snapshot of a
// cluster the charter names, and files it in inventory/ under a name it makes
// itself.

// K8sInbox is the folder, inside the environment folder.
const K8sInbox = "k8s-inbox"

const (
	k8sInboxBytes = 32 << 20
	k8sInboxFiles = 50 // taken in at one time
	k8sRefused    = 10 // refused files kept for the owner to look at
)

// ImportK8s moves the cluster snapshots waiting in the inbox into the
// inventory folder. isCluster says whether the charter has a host of that
// name with collector k8s. A file that is anything else is renamed to
// <name>.refused and named in problems; it is never used.
func ImportK8s(env string, isCluster func(host string) bool, now time.Time) (imported, problems []string) {
	inbox := filepath.Join(env, K8sInbox)
	entries, err := os.ReadDir(inbox)
	if err != nil {
		return nil, nil // no inbox: no cluster is read here
	}
	var names, refused []string
	for _, e := range entries {
		switch n := strings.ToLower(e.Name()); {
		case strings.HasSuffix(n, ".json"):
			names = append(names, e.Name())
		case strings.HasSuffix(n, ".refused"):
			refused = append(refused, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) > k8sInboxFiles {
		names = names[:k8sInboxFiles]
	}
	refuse := func(name, why string) {
		problems = append(problems, fmt.Sprintf("%s: %s; not used", filepath.Join(K8sInbox, name), why))
		p := filepath.Join(inbox, name)
		if os.Rename(p, p+".refused") != nil {
			os.Remove(p)
		}
		refused = append(refused, name+".refused")
	}
	for _, name := range names {
		p := filepath.Join(inbox, name)
		st, err := os.Lstat(p)
		switch {
		case err != nil:
			continue
		case !st.Mode().IsRegular():
			refuse(name, "not a plain file")
			continue
		case st.Size() > k8sInboxBytes:
			refuse(name, fmt.Sprintf("larger than %d MB", k8sInboxBytes>>20))
			continue
		}
		s, err := snapshot.Load(p)
		if err != nil {
			refuse(name, "not a whitehat snapshot")
			continue
		}
		if why := k8sFits(s, isCluster, now); why != "" {
			refuse(name, why)
			continue
		}
		dir := filepath.Join(env, "inventory")
		if err := safefile.MkdirAll(dir, 0o750); err != nil {
			problems = append(problems, err.Error())
			return imported, problems
		}
		// The name is made here from checked values, not taken from the file.
		dst := filepath.Join(dir, fmt.Sprintf("%s-%s.json", s.Host, s.CollectedAt.UTC().Format("20060102T150405Z")))
		if _, err := os.Stat(dst); err != nil {
			if err := s.Save(dst); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", dst, err))
				continue
			}
			imported = append(imported, dst)
		}
		os.Remove(p)
	}
	sort.Strings(refused)
	for len(refused) > k8sRefused {
		os.Remove(filepath.Join(inbox, refused[0]))
		refused = refused[1:]
	}
	return imported, problems
}

// k8sFits says why a snapshot from the inbox is not one to take in, or "".
func k8sFits(s *snapshot.Snapshot, isCluster func(string) bool, now time.Time) string {
	switch {
	case s.Platform != K8sPlatform:
		return "it is a " + clipK8s(s.Platform) + " snapshot, and only a cluster's own may come in this way"
	case !k8sHostRe.MatchString(s.Host) || !isCluster(s.Host):
		return "it names a host that is not a cluster (collector k8s) in the charter"
	case s.Osquery.Path != "" || s.Osquery.Version != "" || s.Osquery.SHA256 != "":
		return "it claims to come from osquery"
	case s.CollectedAt.After(now.Add(snapshot.FutureTolerance)):
		return "it is dated in the future"
	}
	for name := range s.Tables {
		if !K8sTables[name] {
			return "it holds a table a cluster's snapshot never has (" + clipK8s(name) + ")"
		}
	}
	return ""
}

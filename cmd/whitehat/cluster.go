package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/llm"
	"whitehat/internal/relsign"
	"whitehat/internal/safefile"
)

// The collector inside a cluster (deploy/k8s-collector) is a pod that runs an
// image of whitehat. After an upgrade of whitehat it went on running the old
// image until a person applied the manifest again, and the list only said so.
// Where the charter says cluster_collector: update, a round moves that one
// CronJob to the image of the whitehat that runs the round.
//
// It goes through kubectl, with the access of the person whose task runs the
// round, to the cluster kubectl reaches by itself. Before it changes anything
// it reads the CronJob and goes on only when all of this holds:
//   - its one container is whitehat's collector, and runs the image of a
//     release of whitehat (an image you built yourself is left alone);
//   - that release is older than this whitehat;
//   - the host it collects for (-host) is a host of this charter with
//     collector k8s;
//   - the image of this version is published, so the pod can pull it, and is
//     the one the owner of the release signed (internal/relsign).
//
// The command it then runs is made of constants, this program's own version
// and the digest of that version's image from the signed list, which must be
// "sha256:" and 64 hex digits. Nothing read from the cluster, a host or a
// file goes into it. The image is named by that digest, so the pod runs what
// the owner signed, whatever the registry offers under that version later.
// Once for each version; to go back: kubectl set image with the older
// version.

const (
	clusterImage     = "ghcr.io/dv1-321/whitehat"
	clusterNamespace = "whitehat-collector"
	clusterJob       = "whitehat-collect"
	clusterContainer = "collect"
	clusterFile      = "cluster.json"
)

var (
	releaseRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// kubectl runs kubectl with the given words; a test puts its own here.
var kubectl = func(ctx context.Context, args ...string) (string, error) {
	path, err := exec.LookPath("kubectl")
	if err != nil {
		return "", fmt.Errorf("kubectl was not found")
	}
	// With administrator rights, only a kubectl that a person without them
	// cannot replace is run.
	if collect.Elevated() {
		if p := collect.BinaryProblem(path); p != "" {
			return "", fmt.Errorf("kubectl at %s is not run with administrator rights: %s", path, p)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// imagePublished asks the registry for the digest of a version's image, ""
// when it is not there; a test puts its own here. It sends the image's public
// name and nothing else.
var imagePublished = func(ctx context.Context, version string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	repo := strings.TrimPrefix(clusterImage, "ghcr.io/")
	client := &http.Client{Timeout: 30 * time.Second}
	get := func(method, u, token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "whitehat/"+Version)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
		}
		return client.Do(req)
	}
	resp, err := get("GET", "https://ghcr.io/token?service=ghcr.io&scope="+url.QueryEscape("repository:"+repo+":pull"), "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var t struct {
		Token string `json:"token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&t) != nil || t.Token == "" {
		return "", fmt.Errorf("the registry gave no token (HTTP %d)", resp.StatusCode)
	}
	head, err := get("HEAD", "https://ghcr.io/v2/"+repo+"/manifests/"+version, t.Token)
	if err != nil {
		return "", err
	}
	head.Body.Close()
	switch head.StatusCode {
	case http.StatusOK:
		d := head.Header.Get("Docker-Content-Digest")
		if !digestRe.MatchString(d) {
			return "", fmt.Errorf("the registry named no digest for the image")
		}
		return d, nil
	case http.StatusNotFound:
		return "", nil
	}
	return "", fmt.Errorf("the registry answered HTTP %d", head.StatusCode)
}

// clusterTried is the note of what a round last tried on the collector in the
// cluster: as which version of this whitehat, when, and how it ended.
type clusterTried struct {
	As   string    `json:"as"`
	At   time.Time `json:"at"`
	How  string    `json:"how"` // updated, current, own-image, other-host, unpublished, unreachable, unsigned, failed
	From string    `json:"from,omitempty"`
}

func loadClusterTried(dir string) clusterTried {
	var t clusterTried
	b, err := os.ReadFile(filepath.Join(dir, agent.Dir, clusterFile))
	if err != nil || len(b) > 1<<16 || json.Unmarshal(b, &t) != nil {
		return clusterTried{}
	}
	return t
}

// clusterDue says whether a round should look at the collector in the cluster
// now: the charter allows it, this is a release of whitehat, a cluster of the
// charter was last read by an older one, and it was not tried for this version
// yet, or what stood in the way then may have passed. A cluster that was not
// reached and an image that was not published yet are asked about again by the
// next hourly round: both pass by themselves and asking costs one request. A
// change that failed waits six hours, and so does an image its owner did not
// sign.
const clusterSoon = 50 * time.Minute

func clusterDue(c *charter.Charter, hosts []agent.Host, tried clusterTried, now time.Time) (bool, string) {
	if c == nil || c.Rules.ClusterCollector != "update" || !releaseRe.MatchString(Version) {
		return false, ""
	}
	behind := ""
	for _, h := range hosts {
		if h.Collector == "k8s" && h.ReadBy != "" && collect.CompareDotted(h.ReadBy, Version) < 0 {
			behind = h.Name
			break
		}
	}
	if behind == "" {
		return false, ""
	}
	if tried.As == Version {
		wait := time.Duration(-1)
		switch tried.How {
		case "unreachable", "unpublished":
			wait = clusterSoon
		case "failed", "unsigned":
			wait = agent.ReachRetry
		}
		if wait < 0 || now.Sub(tried.At) < wait {
			return false, ""
		}
	}
	return true, "the collector in the cluster " + behind + " runs an older whitehat than this one, and the charter says cluster_collector: update"
}

// cronJob is what is read of the collector's CronJob.
type cronJob struct {
	Spec struct {
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name  string   `json:"name"`
							Image string   `json:"image"`
							Args  []string `json:"args"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

// clusterPlan reads the answer of "kubectl get cronjob -o json" and says
// whether the CronJob may be moved to this version: how is "" when it may,
// and else why not (see clusterTried.How). from is the version it runs now.
func clusterPlan(out string, c *charter.Charter) (how, from string) {
	var j cronJob
	if json.Unmarshal([]byte(out), &j) != nil {
		return "failed", ""
	}
	cs := j.Spec.JobTemplate.Spec.Template.Spec.Containers
	if len(cs) != 1 || cs[0].Name != clusterContainer {
		return "own-image", ""
	}
	ver, ok := strings.CutPrefix(cs[0].Image, clusterImage+":")
	// A release named with its digest (version@sha256:...) is a release too.
	if v, d, pinned := strings.Cut(ver, "@"); pinned {
		ver, ok = v, ok && digestRe.MatchString(d)
	}
	if !ok || !releaseRe.MatchString(ver) {
		return "own-image", ""
	}
	host := ""
	for i, a := range cs[0].Args {
		if a == "-host" && i+1 < len(cs[0].Args) {
			host = cs[0].Args[i+1]
		}
	}
	if h, ok := c.Host(host); !ok || h.Collector != "k8s" {
		return "other-host", ver
	}
	if collect.CompareDotted(ver, Version) >= 0 {
		return "current", ver
	}
	return "", ver
}

// updateCluster is the round's step "cluster". It returns a step when it
// changed the CronJob or tried to and failed; when there was nothing for it to
// do it only notes that, so that it does not look again for this version.
func updateCluster(ctx context.Context, dir string, c *charter.Charter, hosts []agent.Host, noNet, dry bool, now time.Time) (agent.Step, bool) {
	do, why := clusterDue(c, hosts, loadClusterTried(dir), now)
	if !do || sealGate(dir) != nil {
		return agent.Step{}, false
	}
	s := agent.Step{ID: "cluster", Why: why, OK: true}
	if dry {
		fmt.Printf("would: %s, because %s\n", s.Did(), why)
		return agent.Step{}, false
	}
	note := func(how, from string) {
		b, _ := json.MarshalIndent(clusterTried{As: Version, At: now.UTC(), How: how, From: from}, "", "  ")
		safefile.MkdirAll(filepath.Join(dir, agent.Dir), 0o750)
		if err := safefile.Write(filepath.Join(dir, agent.Dir, clusterFile), append(b, '\n'), 0o640); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: could not note what it tried on the cluster:", err)
		}
	}
	out, err := kubectl(ctx, "-n", clusterNamespace, "get", "cronjob", clusterJob, "-o", "json")
	if err != nil {
		// No kubectl, no cluster reached, or no such CronJob there: nothing a
		// round can do, and nothing went wrong that the owner must hear of.
		fmt.Fprintln(os.Stderr, "whitehat agent: the collector in the cluster was not looked at:", feeds.Clean(llm.Clip(err.Error(), 200)))
		note("unreachable", "")
		return agent.Step{}, false
	}
	how, from := clusterPlan(out, c)
	if how != "" {
		fmt.Fprintf(os.Stderr, "whitehat agent: the collector in the cluster is left as it is (%s)\n", how)
		note(how, from)
		return agent.Step{}, false
	}
	if noNet {
		return agent.Step{}, false // asking the registry uses the internet; the next round asks
	}
	digest, err := imagePublished(ctx, Version)
	if err != nil || !digestRe.MatchString(digest) {
		fmt.Fprintln(os.Stderr, "whitehat agent: the image of whitehat "+Version+" is not published (yet), so the collector in the cluster stays on "+from)
		note("unpublished", from)
		return agent.Step{}, false
	}
	sums, unsigned, err := signedSums(ctx, Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat agent: the signed list of release "+Version+" could not be fetched, so the collector in the cluster stays on "+from)
		note("unreachable", from)
		return agent.Step{}, false
	}
	if unsigned == "" && digest != "sha256:"+sums[relsign.ImagePrefix+Version] {
		unsigned = "the image in the registry is not the one in the list its owner signed"
	}
	if unsigned != "" {
		s.OK, s.Note = false, "the image of whitehat "+Version+" was not used: "+feeds.Clean(unsigned)
		note("unsigned", from)
		return s, true
	}
	// Constants, this program's own version, checked above to be digits and
	// dots, and the signed digest, checked to be hex digits.
	if _, err := kubectl(ctx, "-n", clusterNamespace, "set", "image", "cronjob/"+clusterJob, clusterContainer+"="+clusterImage+":"+Version+"@"+digest); err != nil {
		s.OK, s.Note = false, feeds.Clean(llm.Clip(err.Error(), 200))
		note("failed", from)
		return s, true
	}
	s.Note = "from whitehat " + from + " to " + Version
	note("updated", from)
	return s, true
}

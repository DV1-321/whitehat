package collect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// The Kubernetes collector runs as a pod inside the cluster it reads. It asks
// the cluster's own API a fixed list of questions with the service account the
// cluster gave its pod, and writes one snapshot. It sends GET requests only,
// to that one address only, and it follows no redirect, so the token goes
// nowhere else.
//
// What it keeps is chosen field by field below. A pod's definition can hold
// passwords (the values of its environment variables); those fields are never
// read into anything, so they cannot reach the snapshot. Secrets and
// ConfigMaps are not asked for at all, and the role in deploy/k8s-collector
// does not allow them.

// K8sPlatform is the platform a cluster's snapshot names.
const K8sPlatform = "kubernetes"

// K8sQuery is one fixed question to the API.
type K8sQuery struct {
	Table string
	Path  string // always a list of one kind of object, cluster-wide
	Why   string
}

// K8sPack is every request the collector can make. /version is asked first
// and is not in this list because it is not a list of objects.
var K8sPack = []K8sQuery{
	{"k8s_nodes", "/api/v1/nodes", "the machines of the cluster and the versions they run"},
	{"k8s_namespaces", "/api/v1/namespaces", "the namespaces and which pod security level each enforces"},
	{"k8s_pods", "/api/v1/pods", "which pods run, and which of them reach into the machine: privileged, the node's network or processes, folders of the node"},
	{"k8s_services", "/api/v1/services", "which services can be reached from outside the cluster"},
	{"k8s_volumes", "/api/v1/persistentvolumes", "which folders of the node are handed to pods as volumes"},
	{"k8s_bindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "who holds cluster-wide rights, cluster-admin above all"},
}

// K8sTables is every table a cluster's snapshot may hold. A snapshot with any
// other table is refused when it is taken in (ImportK8s).
var K8sTables = map[string]bool{"k8s_info": true, "k8s_version": true, "k8s_containers": true}

func init() {
	for _, q := range K8sPack {
		K8sTables[q.Table] = true
	}
}

const (
	k8sAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	k8sPageBytes  = 64 << 20 // one page of one list
	k8sPageItems  = 500
	k8sMaxItems   = 20000 // per kind; more than this is cut, and said
	k8sMaxPages   = 100
	k8sMaxCell    = 400
)

// K8sOptions configures one collection.
type K8sOptions struct {
	Host    string // the cluster's name in the charter
	Version string
	Timeout time.Duration // for each request
	Stderr  io.Writer

	// For tests. Empty: the pod's own service account and API address.
	AccountDir string
	Server     string // https://host:port
}

var k8sHostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// RunK8s reads the cluster this process runs in.
func RunK8s(ctx context.Context, opt K8sOptions) (*snapshot.Snapshot, error) {
	if !k8sHostRe.MatchString(opt.Host) {
		return nil, fmt.Errorf("-host must be the cluster's name in the charter (lowercase letters, digits, '.', '_' or '-')")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 60 * time.Second
	}
	if opt.Stderr == nil {
		opt.Stderr = io.Discard
	}
	dir := opt.AccountDir
	if dir == "" {
		dir = k8sAccountDir
	}
	token, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil {
		return nil, fmt.Errorf("no service account token (%w). This command runs inside the cluster, as the pod deploy/k8s-collector sets up; see docs/K8S.md", err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("the cluster's certificate could not be read: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the cluster's certificate (ca.crt) is not a certificate")
	}
	server := opt.Server
	if server == "" {
		h, p := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if h == "" || p == "" {
			return nil, errors.New("KUBERNETES_SERVICE_HOST is not set: this command runs inside the cluster; see docs/K8S.md")
		}
		server = "https://" + net.JoinHostPort(h, p)
	}
	base, err := url.Parse(server)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("the API address %q is not an https address", server)
	}
	k := &k8sClient{
		base: base, token: strings.TrimSpace(string(token)), timeout: opt.Timeout,
		http: &http.Client{
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: nil},
			// The token is for this one address. A redirect is refused.
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
		},
	}
	ns, _ := os.ReadFile(filepath.Join(dir, "namespace"))
	s := &snapshot.Snapshot{
		Schema: snapshot.Schema, Host: opt.Host, CollectedAt: time.Now().UTC().Truncate(time.Second), Platform: K8sPlatform,
		Collector: snapshot.Collector{Version: opt.Version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH},
		Osquery:   snapshot.Osquery{Flags: []string{}},
		Tables:    map[string]snapshot.Table{},
	}
	var asked []string
	put := func(table, path string, rows []map[string]string, took time.Duration, err error) {
		sum := sha256.Sum256([]byte("GET " + path))
		t := snapshot.Table{Source: "kubernetes-api", Query: "GET " + path, QuerySHA: hex.EncodeToString(sum[:]), Rows: rows, Millis: took.Milliseconds()}
		if t.Rows == nil {
			t.Rows = []map[string]string{}
		}
		if err != nil {
			t.Error = clipK8s(err.Error())
			fmt.Fprintf(opt.Stderr, "  %-16s could not be read: %s\n", table, t.Error)
		} else {
			fmt.Fprintf(opt.Stderr, "  %-16s %d rows\n", table, len(rows))
		}
		s.Tables[table] = t
		asked = append(asked, path)
	}

	// The version comes first: when even this fails, nothing else will work,
	// and the reason is worth more than six failed tables.
	start := time.Now()
	var ver struct {
		GitVersion string `json:"gitVersion"`
		Platform   string `json:"platform"`
	}
	if err := k.get(ctx, "/version", nil, &ver); err != nil {
		return nil, fmt.Errorf("the cluster's API did not answer: %w", err)
	}
	put("k8s_version", "/version", []map[string]string{{"git_version": clipK8s(ver.GitVersion), "platform": clipK8s(ver.Platform)}}, time.Since(start), nil)

	for _, q := range K8sPack {
		start := time.Now()
		var rows, extra []map[string]string
		// Each object is turned into its row as its page arrives, and the
		// object is dropped: the whole list is never held at once.
		cut, err := k.list(ctx, q.Path, func(raw json.RawMessage) {
			switch q.Table {
			case "k8s_nodes":
				rows = append(rows, k8sNode(raw))
			case "k8s_namespaces":
				rows = append(rows, k8sNamespace(raw))
			case "k8s_pods":
				p, cs := k8sPod(raw)
				rows, extra = append(rows, p), append(extra, cs...)
			case "k8s_services":
				rows = append(rows, k8sService(raw))
			case "k8s_volumes":
				rows = append(rows, k8sVolume(raw))
			case "k8s_bindings":
				rows = append(rows, k8sBinding(raw)...)
			}
		})
		if cut {
			s.Warnings = append(s.Warnings, fmt.Sprintf("k8s-partial: %s: the list did not end after %d objects or %d pages; the rest were not read", q.Table, k8sMaxItems, k8sMaxPages))
		}
		put(q.Table, q.Path, rows, time.Since(start), err)
		if q.Table == "k8s_pods" {
			put("k8s_containers", q.Path, extra, 0, err)
			asked = asked[:len(asked)-1]
		}
	}
	sort.Strings(asked)
	s.Tables["k8s_info"] = snapshot.Table{Source: "kubernetes-api", Query: "what this collection asked the API", Rows: []map[string]string{{
		"requests": strings.Join(asked, " "), "method": "GET", "namespace": clipK8s(strings.TrimSpace(string(ns))),
	}}}
	return s, nil
}

type k8sClient struct {
	base    *url.URL
	token   string
	timeout time.Duration
	http    *http.Client
}

// get makes one GET request to a fixed path and decodes the answer.
func (k *k8sClient) get(ctx context.Context, path string, query url.Values, into any) error {
	u := *k.base
	u.Path, u.RawQuery = path, query.Encode()
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Accept", "application/json")
	resp, err := k.http.Do(req)
	if err != nil {
		// The error of the HTTP client names the address and never the token.
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("the cluster refused (%d): the service account may not read %s", resp.StatusCode, path)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the cluster answered %d for %s", resp.StatusCode, path)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, k8sPageBytes+1))
	if err != nil {
		return err
	}
	if len(body) > k8sPageBytes {
		return fmt.Errorf("the answer for %s is larger than %d MB; refused", path, k8sPageBytes>>20)
	}
	return json.Unmarshal(body, into)
}

// list reads every object of one kind, page by page, and hands each to each.
// It stops, and says so with cut, after k8sMaxItems objects or k8sMaxPages
// pages: a cluster that never ends its list does not keep the pod busy.
func (k *k8sClient) list(ctx context.Context, path string, each func(json.RawMessage)) (cut bool, err error) {
	next, n := "", 0
	for page := 0; ; page++ {
		q := url.Values{"limit": {strconv.Itoa(k8sPageItems)}}
		if next != "" {
			q.Set("continue", next)
		}
		var body struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []json.RawMessage `json:"items"`
		}
		if err := k.get(ctx, path, q, &body); err != nil {
			return false, err
		}
		for _, it := range body.Items {
			if n == k8sMaxItems {
				return true, nil
			}
			n++
			each(it)
		}
		next = body.Metadata.Continue
		if next == "" {
			return false, nil
		}
		if page+1 >= k8sMaxPages {
			return true, nil
		}
	}
}

func clipK8s(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > k8sMaxCell {
		s = wording.Cut(s, k8sMaxCell)
	}
	return s
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

type k8sMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
	Created   string            `json:"creationTimestamp"`
	Owners    []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

func k8sNode(raw json.RawMessage) map[string]string {
	var n struct {
		Metadata k8sMeta `json:"metadata"`
		Status   struct {
			NodeInfo struct {
				Kubelet string `json:"kubeletVersion"`
				OSImage string `json:"osImage"`
				Kernel  string `json:"kernelVersion"`
				Runtime string `json:"containerRuntimeVersion"`
			} `json:"nodeInfo"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	}
	json.Unmarshal(raw, &n)
	ready := "unknown"
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" {
			ready = yes(c.Status == "True")
		}
	}
	i := n.Status.NodeInfo
	return map[string]string{"name": clipK8s(n.Metadata.Name), "kubelet": clipK8s(i.Kubelet), "os_image": clipK8s(i.OSImage),
		"kernel": clipK8s(i.Kernel), "runtime": clipK8s(i.Runtime), "ready": ready}
}

func k8sNamespace(raw json.RawMessage) map[string]string {
	var n struct {
		Metadata k8sMeta `json:"metadata"`
	}
	json.Unmarshal(raw, &n)
	return map[string]string{"name": clipK8s(n.Metadata.Name), "pod_security": clipK8s(n.Metadata.Labels["pod-security.kubernetes.io/enforce"])}
}

var (
	k8sReplicaRe = regexp.MustCompile(`^(.+)-[a-z0-9]{5,10}$`)
	k8sJobRe     = regexp.MustCompile(`^(.+)-[0-9]{6,}$`)
)

// k8sWorkload names what a pod belongs to, so that a finding about it keeps
// its name when the pod is replaced: the pod of a Deployment is called
// name-<hash>-<hash>, and both parts change.
func k8sWorkload(m k8sMeta) (kind, name string) {
	if len(m.Owners) == 0 {
		return "Pod", m.Name
	}
	o := m.Owners[0]
	switch o.Kind {
	case "ReplicaSet":
		if g := k8sReplicaRe.FindStringSubmatch(o.Name); g != nil {
			return "Deployment", g[1]
		}
	case "Job":
		if g := k8sJobRe.FindStringSubmatch(o.Name); g != nil {
			return "CronJob", g[1]
		}
	}
	return o.Kind, o.Name
}

// k8sSecurity is the part of a container's definition that is kept. The
// definition's env, args and command are not in this type, so they are never
// decoded.
type k8sSecurity struct {
	Privileged   *bool `json:"privileged"`
	Escalation   *bool `json:"allowPrivilegeEscalation"`
	RunAsNonRoot *bool `json:"runAsNonRoot"`
	RunAsUser    *int  `json:"runAsUser"`
	Capabilities struct {
		Add []string `json:"add"`
	} `json:"capabilities"`
}

type k8sContainer struct {
	Name     string      `json:"name"`
	Image    string      `json:"image"`
	Security k8sSecurity `json:"securityContext"`
	Ports    []struct {
		HostPort int    `json:"hostPort"`
		Protocol string `json:"protocol"`
	} `json:"ports"`
}

func k8sPod(raw json.RawMessage) (pod map[string]string, containers []map[string]string) {
	var p struct {
		Metadata k8sMeta `json:"metadata"`
		Spec     struct {
			Node        string         `json:"nodeName"`
			Account     string         `json:"serviceAccountName"`
			HostNetwork bool           `json:"hostNetwork"`
			HostPID     bool           `json:"hostPID"`
			HostIPC     bool           `json:"hostIPC"`
			Containers  []k8sContainer `json:"containers"`
			Init        []k8sContainer `json:"initContainers"`
			Volumes     []struct {
				HostPath *struct {
					Path string `json:"path"`
				} `json:"hostPath"`
			} `json:"volumes"`
		} `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	json.Unmarshal(raw, &p)
	kind, workload := k8sWorkload(p.Metadata)
	var paths []string
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil {
			paths = append(paths, clipK8s(v.HostPath.Path))
		}
	}
	sort.Strings(paths)
	ns, name := clipK8s(p.Metadata.Namespace), clipK8s(p.Metadata.Name)
	pod = map[string]string{
		"namespace": ns, "name": name, "kind": clipK8s(kind), "workload": clipK8s(workload), "node": clipK8s(p.Spec.Node),
		"phase": clipK8s(p.Status.Phase), "service_account": clipK8s(p.Spec.Account), "created": clipK8s(p.Metadata.Created),
		"host_network": yes(p.Spec.HostNetwork), "host_pid": yes(p.Spec.HostPID), "host_ipc": yes(p.Spec.HostIPC),
		"host_paths": clipK8s(strings.Join(paths, " ")),
	}
	for i, c := range append(p.Spec.Containers, p.Spec.Init...) {
		var ports []string
		for _, hp := range c.Ports {
			if hp.HostPort > 0 {
				ports = append(ports, fmt.Sprintf("%d/%s", hp.HostPort, strings.ToLower(hp.Protocol)))
			}
		}
		caps := append([]string(nil), c.Security.Capabilities.Add...)
		sort.Strings(caps)
		sc := c.Security
		root := "unset"
		switch {
		case sc.RunAsUser != nil && *sc.RunAsUser == 0:
			root = "yes"
		case sc.RunAsNonRoot != nil && *sc.RunAsNonRoot, sc.RunAsUser != nil:
			root = "no"
		}
		containers = append(containers, map[string]string{
			"namespace": ns, "pod": name, "workload": clipK8s(workload), "container": clipK8s(c.Name), "image": clipK8s(c.Image),
			"init": yes(i >= len(p.Spec.Containers)), "privileged": yes(sc.Privileged != nil && *sc.Privileged),
			"escalation": yes(sc.Escalation == nil || *sc.Escalation), "root": root,
			"capabilities": clipK8s(strings.Join(caps, " ")), "host_ports": strings.Join(ports, " "),
		})
	}
	return pod, containers
}

func k8sService(raw json.RawMessage) map[string]string {
	var s struct {
		Metadata k8sMeta `json:"metadata"`
		Spec     struct {
			Type        string   `json:"type"`
			ClusterIP   string   `json:"clusterIP"`
			ExternalIPs []string `json:"externalIPs"`
			Ports       []struct {
				Port     int    `json:"port"`
				NodePort int    `json:"nodePort"`
				Protocol string `json:"protocol"`
			} `json:"ports"`
		} `json:"spec"`
	}
	json.Unmarshal(raw, &s)
	var ports, nodePorts []string
	for _, p := range s.Spec.Ports {
		proto := strings.ToLower(p.Protocol)
		if proto == "" {
			proto = "tcp"
		}
		ports = append(ports, fmt.Sprintf("%d/%s", p.Port, proto))
		if p.NodePort > 0 {
			nodePorts = append(nodePorts, fmt.Sprintf("%d/%s", p.NodePort, proto))
		}
	}
	return map[string]string{
		"namespace": clipK8s(s.Metadata.Namespace), "name": clipK8s(s.Metadata.Name), "type": clipK8s(s.Spec.Type),
		"cluster_ip": clipK8s(s.Spec.ClusterIP), "external_ips": clipK8s(strings.Join(s.Spec.ExternalIPs, " ")),
		"ports": clipK8s(strings.Join(ports, " ")), "node_ports": clipK8s(strings.Join(nodePorts, " ")),
	}
}

func k8sVolume(raw json.RawMessage) map[string]string {
	var v struct {
		Metadata k8sMeta `json:"metadata"`
		Spec     struct {
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
			Local *struct {
				Path string `json:"path"`
			} `json:"local"`
			Claim *struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"claimRef"`
			Modes []string `json:"accessModes"`
		} `json:"spec"`
	}
	json.Unmarshal(raw, &v)
	row := map[string]string{"name": clipK8s(v.Metadata.Name), "host_path": "", "claim_namespace": "", "claim": "", "modes": clipK8s(strings.Join(v.Spec.Modes, " "))}
	switch {
	case v.Spec.HostPath != nil:
		row["host_path"] = clipK8s(v.Spec.HostPath.Path)
	case v.Spec.Local != nil:
		row["host_path"] = clipK8s(v.Spec.Local.Path)
	}
	if v.Spec.Claim != nil {
		row["claim_namespace"], row["claim"] = clipK8s(v.Spec.Claim.Namespace), clipK8s(v.Spec.Claim.Name)
	}
	return row
}

// k8sBinding gives one row for each subject of a cluster-wide binding.
func k8sBinding(raw json.RawMessage) []map[string]string {
	var b struct {
		Metadata k8sMeta `json:"metadata"`
		RoleRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	}
	json.Unmarshal(raw, &b)
	var rows []map[string]string
	for _, s := range b.Subjects {
		rows = append(rows, map[string]string{
			"binding": clipK8s(b.Metadata.Name), "role": clipK8s(b.RoleRef.Name),
			"subject_kind": clipK8s(s.Kind), "subject": clipK8s(s.Name), "subject_namespace": clipK8s(s.Namespace),
		})
	}
	return rows
}

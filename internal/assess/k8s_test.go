package assess

import (
	"regexp"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/snapshot"
)

const k8sCharter = "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| cluster1 | kubernetes | medium |\n| pc1 | windows | medium |\n" +
	"## Expected listeners\n| host | port | proto |\n|---|---|---|\n| cluster1 | 30443 | tcp |\n"

// findingKeyRe is the pattern of internal/fix, which this package cannot import.
var findingKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,199}$`)

// clusterSnap is a quiet cluster: its own parts reach into the machine, and
// nothing else does.
func clusterSnap(over map[string]rowset) *snapshot.Snapshot {
	tables := map[string]rowset{
		"k8s_info":       {{"method": "GET"}},
		"k8s_version":    {{"git_version": "v1.34.1"}},
		"k8s_nodes":      {{"name": "n1", "kubelet": "v1.34.1", "os_image": "Docker Desktop", "runtime": "containerd://2"}},
		"k8s_namespaces": {{"name": "kube-system"}, {"name": "shop"}},
		"k8s_pods": {
			{"namespace": "kube-system", "name": "kube-proxy-abcde", "kind": "DaemonSet", "workload": "kube-proxy", "phase": "Running", "host_network": "yes", "host_pid": "no", "host_ipc": "no", "host_paths": "/lib/modules"},
			{"namespace": "shop", "name": "web-1", "kind": "Deployment", "workload": "web", "phase": "Running", "host_network": "no", "host_pid": "no", "host_ipc": "no", "host_paths": ""},
		},
		"k8s_containers": {
			{"namespace": "kube-system", "pod": "kube-proxy-abcde", "workload": "kube-proxy", "container": "kube-proxy", "image": "kube-proxy:1", "privileged": "yes"},
			{"namespace": "shop", "pod": "web-1", "workload": "web", "container": "app", "image": "example/web:1", "privileged": "no"},
		},
		"k8s_services": {{"namespace": "shop", "name": "web", "type": "ClusterIP", "ports": "80/tcp"}, {"namespace": "shop", "name": "admin", "type": "NodePort", "ports": "443/tcp", "node_ports": "30443/tcp"}},
		"k8s_volumes":  {},
		"k8s_bindings": {{"binding": "cluster-admin", "role": "cluster-admin", "subject_kind": "Group", "subject": "system:masters"}, {"binding": "view", "role": "view", "subject_kind": "ServiceAccount", "subject": "reader", "subject_namespace": "shop"}},
	}
	for k, v := range over {
		tables[k] = v
	}
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "cluster1", CollectedAt: Now.Add(-3600e9), Platform: collect.K8sPlatform, Tables: map[string]snapshot.Table{}}
	for k, v := range tables {
		s.Tables[k] = snapshot.Table{Source: "kubernetes-api", Rows: v}
	}
	return s
}

func clusterRun(t *testing.T, s, prev *snapshot.Snapshot) *Result {
	t.Helper()
	c, err := charter.Parse(k8sCharter)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := c.Host("cluster1"); h.Collector != "k8s" {
		t.Fatalf("collector of a cluster: %q", h.Collector)
	}
	in := Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"cluster1": s}, Now: Now}
	if prev != nil {
		in.Previous = map[string]*snapshot.Snapshot{"cluster1": prev}
	}
	r := Run(in)
	for _, f := range r.Findings {
		if !findingKeyRe.MatchString(f.Key) || strings.Contains(f.Key, "..") {
			t.Errorf("the key %q is not one a finding can have", f.Key)
		}
	}
	return r
}

// k8sOnly leaves out what is about the other host of the charter.
func k8sOnly(r *Result) map[string]Finding {
	m := map[string]Finding{}
	for k, f := range keys(r) {
		if f.Host == "cluster1" {
			m[k] = f
		}
	}
	return m
}

func TestK8sQuiet(t *testing.T) {
	r := clusterRun(t, clusterSnap(nil), nil)
	got := k8sOnly(r)
	// The cluster's own parts are listed once, as information; the NodePort
	// the charter expects is not reported.
	if len(got) != 1 || got["k8s/cluster1/system-reach"].Severity != "info" {
		t.Fatalf("a quiet cluster has findings: %+v", got)
	}
	status := map[string]string{}
	for _, c := range r.Checks {
		if c.Host == "cluster1" {
			status[c.Name] = c.Status
		}
	}
	for _, n := range []string{"inventory", "cluster collection", "pods that reach into the machine", "services reachable from outside", "folders of the machine handed to pods", "who holds cluster-admin"} {
		if status[n] != "pass" {
			t.Errorf("check %q: %q", n, status[n])
		}
	}
	if v := r.Hosts["cluster1"]; v.OSName != "Kubernetes" || v.OSVersion != "v1.34.1" {
		t.Errorf("host view: %+v", v)
	}
}

func TestK8sFindings(t *testing.T) {
	s := clusterSnap(nil)
	add := func(table string, rows ...map[string]string) {
		tb := s.Tables[table]
		tb.Rows = append(tb.Rows, rows...)
		s.Tables[table] = tb
	}
	add("k8s_pods",
		map[string]string{"namespace": "shop", "name": "tool-x", "kind": "Deployment", "workload": "tool", "phase": "Running", "host_pid": "yes", "host_network": "no", "host_ipc": "no", "host_paths": "/var/run/docker.sock /data/tool"},
		map[string]string{"namespace": "shop", "name": "old-job", "kind": "Job", "workload": "old-job", "phase": "Succeeded", "host_pid": "yes"},
		map[string]string{"namespace": "shop", "name": "net-1", "kind": "Pod", "workload": "net-1", "phase": "Running", "host_pid": "no", "host_network": "no", "host_ipc": "no"})
	add("k8s_containers",
		map[string]string{"namespace": "shop", "pod": "tool-x", "workload": "tool", "container": "main", "image": "example/tool:2", "privileged": "yes", "capabilities": "SYS_ADMIN"},
		map[string]string{"namespace": "shop", "pod": "net-1", "workload": "net-1", "container": "c", "image": "example/net:1", "privileged": "no", "capabilities": "NET_RAW"})
	add("k8s_services",
		map[string]string{"namespace": "shop", "name": "open", "type": "LoadBalancer", "ports": "8080/tcp", "node_ports": "31000/tcp"})
	add("k8s_volumes",
		map[string]string{"name": "drive", "host_path": "/run/desktop/mnt/host/c", "claim_namespace": "shop", "claim": "all"},
		map[string]string{"name": "inbox", "host_path": "/run/desktop/mnt/host/c/env/k8s-inbox", "claim_namespace": "whitehat-collector", "claim": "inbox"})
	add("k8s_bindings",
		map[string]string{"binding": "b-sa", "role": "cluster-admin", "subject_kind": "ServiceAccount", "subject": "deployer", "subject_namespace": "shop"},
		map[string]string{"binding": "b-anon", "role": "cluster-admin", "subject_kind": "User", "subject": "system:anonymous"},
		map[string]string{"binding": "docker-for-desktop-binding", "role": "cluster-admin", "subject_kind": "Group", "subject": "system:serviceaccounts:kube-system"},
		map[string]string{"binding": "b-user", "role": "cluster-admin", "subject_kind": "User", "subject": "Alex@Example"})
	got := k8sOnly(clusterRun(t, s, nil))
	for key, sev := range map[string]string{
		"k8s/cluster1/reach/shop/tool":                                        "high",
		"k8s/cluster1/service/shop/open":                                      "medium",
		"k8s/cluster1/volume/drive":                                           "high",
		"k8s/cluster1/volumes":                                                "info",
		"k8s/cluster1/cluster-admin/serviceaccount/shop/deployer":             "high",
		"k8s/cluster1/cluster-admin/user/system-anonymous":                    "critical",
		"k8s/cluster1/cluster-admin/group/system-serviceaccounts-kube-system": "low",
		"k8s/cluster1/cluster-admin/user/alex-example":                        "medium",
		"k8s/cluster1/system-reach":                                           "info",
	} {
		if f, ok := got[key]; !ok || f.Severity != sev {
			t.Errorf("%s: found %v with severity %q, want %q", key, ok, f.Severity, sev)
		}
	}
	if len(got) != 9 {
		for k := range got {
			t.Log(k)
		}
		t.Errorf("%d findings, want 9: a finished job and one added NET_RAW are not findings", len(got))
	}
	d := got["k8s/cluster1/reach/shop/tool"].Detail
	for _, want := range []string{"hostPID", "/var/run/docker.sock of the node, from where", "the folder /data/tool", "is privileged", "SYS_ADMIN"} {
		if !strings.Contains(d, want) {
			t.Errorf("the detail lacks %q:\n%s", want, d)
		}
	}
	if d := got["k8s/cluster1/service/shop/open"].Detail; !strings.Contains(d, "8080/tcp, 31000/tcp") {
		t.Errorf("service detail: %s", d)
	}
}

// One more of the cluster's own parts is reported when it was not there at the
// collection before, and only then.
func TestK8sNewSystemPod(t *testing.T) {
	prev := clusterSnap(nil)
	s := clusterSnap(nil)
	tb := s.Tables["k8s_pods"]
	tb.Rows = append(tb.Rows, map[string]string{"namespace": "kube-system", "name": "helper-zzzzz", "kind": "DaemonSet", "workload": "helper", "phase": "Running", "host_pid": "yes"})
	s.Tables["k8s_pods"] = tb
	if got := k8sOnly(clusterRun(t, s, nil)); len(got) != 1 {
		t.Errorf("without an earlier inventory nothing can be new: %v", got)
	}
	got := k8sOnly(clusterRun(t, s, prev))
	if f, ok := got["k8s/cluster1/new-system-pod/kube-system/helper"]; !ok || f.Severity != "medium" || len(got) != 2 {
		t.Errorf("findings: %+v", got)
	}
	if got := k8sOnly(clusterRun(t, s, s)); len(got) != 1 {
		t.Errorf("a part that was there before is not new: %v", got)
	}
}

// What the pod could not read is a finding, and the check on it is skipped
// instead of passed.
func TestK8sUnread(t *testing.T) {
	s := clusterSnap(nil)
	s.Tables["k8s_bindings"] = snapshot.Table{Source: "kubernetes-api", Error: "the cluster refused (403)"}
	r := clusterRun(t, s, nil)
	if f, ok := k8sOnly(r)["collector/cluster1/k8s-partial"]; !ok || !strings.Contains(f.Detail, "k8s_bindings") {
		t.Errorf("findings: %+v", k8sOnly(r))
	}
	for _, c := range r.Checks {
		if c.Host == "cluster1" && c.Name == "who holds cluster-admin" && c.Status != "skip" {
			t.Errorf("the check passed on a table that was not read: %+v", c)
		}
	}
}

// A cluster's inventory filed under a computer's name, or the other way
// round, is not assessed and is a finding.
func TestK8sMismatch(t *testing.T) {
	c, err := charter.Parse(k8sCharter)
	if err != nil {
		t.Fatal(err)
	}
	asPC := clusterSnap(nil)
	asPC.Host = "pc1"
	r := Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"pc1": asPC}, Now: Now})
	if _, ok := keys(r)["coverage/pc1/wrong-platform"]; !ok {
		t.Errorf("a cluster's inventory under a computer's name was accepted: %v", keys(r))
	}
	asCluster := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "cluster1", CollectedAt: Now.Add(-3600e9), Platform: "windows", Tables: map[string]snapshot.Table{}}
	r = Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"cluster1": asCluster}, Now: Now})
	if _, ok := keys(r)["coverage/cluster1/wrong-platform"]; !ok {
		t.Errorf("a computer's inventory under a cluster's name was accepted: %v", keys(r))
	}
}

func TestK8sDeepPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/etc": true, "/var/run/docker.sock": true, "/run/desktop/mnt/host/c": true, "/run/desktop/mnt/host/c/": true,
		"/var/lib/kubelet/pods": true, "/run/desktop/mnt/host/c/env/k8s-inbox": false, "/data/app": false, "/lib/modules": false,
	} {
		if got := k8sDeep(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

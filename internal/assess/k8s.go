package assess

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/snapshot"
)

// A cluster is assessed from the snapshot its own pod wrote (collect.RunK8s).
// The checks are about one thing: which ways lead from the cluster into the
// machine it runs on, and from outside into the cluster. What the programs in
// the pods do, and whether their images hold known weaknesses, is not checked.

// k8sSystem are the namespaces of the cluster's own parts. Pods there reach
// into the machine by design (the network proxy, the storage provisioner), so
// they are reported once, together, and singly only when one is new.
var k8sSystem = map[string]bool{"kube-system": true, "kube-public": true, "kube-node-lease": true}

// k8sDeepPaths are folders of the node from which the node itself can be
// taken over: its whole disk, its settings, the container runtime's socket,
// the kubelet's files. On Docker Desktop /run/desktop/mnt/host is the drives
// of the Windows computer.
var k8sDeepPaths = []string{"/", "/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib",
	"/var", "/var/run", "/run", "/var/lib", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/var/lib/etcd",
	"/var/run/docker.sock", "/run/docker.sock", "/run/containerd", "/run/containerd/containerd.sock", "/etc/kubernetes",
	"/run/desktop/mnt/host", "/mnt/host", "/host_mnt"}

// k8sDeep reports whether a folder of the node is one of those, or the top of
// a drive of the computer under Docker Desktop.
func k8sDeep(p string) bool {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	if p == "" {
		return true // "/"
	}
	for _, d := range k8sDeepPaths {
		if p == d {
			return true
		}
	}
	for _, pre := range []string{"/run/desktop/mnt/host/", "/mnt/host/", "/host_mnt/"} {
		// The top of a drive (/run/desktop/mnt/host/c) or a user's whole
		// profile folder; a folder further down is an ordinary one.
		if rest, ok := strings.CutPrefix(p, pre); ok && !strings.Contains(rest, "/") {
			return true
		}
	}
	return strings.HasPrefix(p, "/etc/kubernetes/") || strings.HasPrefix(p, "/var/lib/kubelet/") || strings.HasPrefix(p, "/var/lib/etcd/")
}

// k8sStrongCaps are added capabilities that amount to being privileged.
var k8sStrongCaps = map[string]bool{"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_PTRACE": true, "SYS_RAWIO": true, "DAC_READ_SEARCH": true, "BPF": true}

// k8sWeakCaps are added capabilities worth a line, and no more.
var k8sWeakCaps = map[string]bool{"NET_ADMIN": true, "NET_RAW": true, "SYS_TIME": true, "SYS_BOOT": true, "SYS_CHROOT": true, "MKNOD": true}

// k8sKey makes a finding's key from names the cluster gave. A key holds
// lowercase letters, digits, '.', '_', '-' and '/' only; anything else in a
// name (the ':' of system:masters, a capital) becomes '-'.
func k8sKey(host string, parts ...string) string {
	key := "k8s/" + host
	for _, p := range parts {
		p = strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '/':
				return r
			}
			return '-'
		}, strings.ToLower(p))
		for strings.Contains(p, "..") {
			p = strings.ReplaceAll(p, "..", ".")
		}
		key += "/" + strings.Trim(p, "/")
	}
	if len(key) > 200 {
		key = key[:200]
	}
	return key
}

// k8sReach is how one workload reaches into the machine.
type k8sReach struct {
	ns, kind, name string
	sev            string
	ways           map[string]bool
	images         map[string]bool
}

func (w *k8sReach) add(sev, way string) {
	w.sev = maxSev(w.sev, sev)
	w.ways[way] = true
}

func (w *k8sReach) id() string { return w.ns + "/" + w.name }

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// k8sReaches works out, for every workload of a snapshot, how it reaches into
// the machine. Workloads that do not are left out.
func k8sReaches(s *snapshot.Snapshot) map[string]*k8sReach {
	out := map[string]*k8sReach{}
	at := func(ns, kind, name string) *k8sReach {
		w := out[ns+"/"+name]
		if w == nil {
			w = &k8sReach{ns: ns, kind: kind, name: name, sev: "info", ways: map[string]bool{}, images: map[string]bool{}}
			out[ns+"/"+name] = w
		}
		return w
	}
	done := func(phase string) bool { return phase == "Succeeded" || phase == "Failed" }
	live := map[string]bool{}
	for _, p := range s.Rows("k8s_pods") {
		if done(p["phase"]) {
			continue
		}
		live[p["namespace"]+"/"+p["name"]] = true
		w := at(p["namespace"], p["kind"], p["workload"])
		if p["host_pid"] == "yes" {
			w.add("high", "it sees every process of the node (hostPID)")
		}
		if p["host_network"] == "yes" {
			w.add("medium", "it uses the node's own network (hostNetwork)")
		}
		if p["host_ipc"] == "yes" {
			w.add("medium", "it shares memory with the node's processes (hostIPC)")
		}
		for _, hp := range strings.Fields(p["host_paths"]) {
			if k8sDeep(hp) {
				w.add("high", "it mounts "+hp+" of the node, from where the node can be taken over")
			} else {
				w.add("medium", "it mounts the folder "+hp+" of the node")
			}
		}
	}
	for _, c := range s.Rows("k8s_containers") {
		if !live[c["namespace"]+"/"+c["pod"]] {
			continue
		}
		w := out[c["namespace"]+"/"+c["workload"]]
		var ways []string
		sev := "info"
		if c["privileged"] == "yes" {
			ways, sev = append(ways, "its container "+c["container"]+" is privileged: it has the node's devices and kernel interfaces"), "high"
		}
		for _, cp := range strings.Fields(c["capabilities"]) {
			cp = strings.TrimPrefix(strings.ToUpper(cp), "CAP_")
			switch {
			case k8sStrongCaps[cp]:
				ways, sev = append(ways, "its container "+c["container"]+" has the capability "+cp+", which is close to privileged"), "high"
			case k8sWeakCaps[cp]:
				ways, sev = append(ways, "its container "+c["container"]+" has the added capability "+cp), maxSev(sev, "low")
			}
		}
		if hp := c["host_ports"]; hp != "" {
			ways, sev = append(ways, "its container "+c["container"]+" opens "+hp+" on the node itself (hostPort)"), maxSev(sev, "medium")
		}
		if len(ways) == 0 {
			if w != nil {
				w.images[c["image"]] = true
			}
			continue
		}
		if w == nil {
			w = at(c["namespace"], "Pod", c["workload"])
		}
		w.images[c["image"]] = true
		for _, way := range ways {
			w.add(sev, way)
		}
	}
	for id, w := range out {
		if len(w.ways) == 0 {
			delete(out, id)
		}
	}
	return out
}

func (r *run) kubernetes(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	name := h.Name
	ver := s.First("k8s_version")
	v.OSName, v.OSVersion = "Kubernetes", ver["git_version"]
	for _, n := range s.Rows("k8s_nodes") {
		v.Notes = append(v.Notes, fmt.Sprintf("Node %s: kubelet %s, %s, %s", n["name"], n["kubelet"], n["os_image"], n["runtime"]))
	}
	running := 0
	for _, p := range s.Rows("k8s_pods") {
		if p["phase"] == "Running" {
			running++
		}
	}
	v.Notes = append(v.Notes, fmt.Sprintf("%d pods running in %d namespaces", running, len(s.Rows("k8s_namespaces"))))

	r.cover(name + " is a cluster read from a pod inside it: which pods reach into the machine, which services can be reached from outside, which folders of the machine are handed to pods, and who holds cluster-admin are checked. What the programs in its pods do, known weaknesses of its images and of Kubernetes itself, rights given inside single namespaces, and network policies are not.")

	// What could not be read. A check that passes on a table that is missing
	// would read as "all clear".
	var unread []string
	for _, t := range []string{"k8s_pods", "k8s_containers", "k8s_services", "k8s_volumes", "k8s_bindings", "k8s_nodes", "k8s_namespaces"} {
		if !s.Has(t) {
			unread = append(unread, t)
		}
	}
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "k8s-partial: ") {
			unread = append(unread, "part of "+strings.SplitN(strings.TrimPrefix(w, "k8s-partial: "), ":", 2)[0])
		}
	}
	if len(unread) > 0 {
		r.check(name, "cluster collection", "fail", "could not read: "+strings.Join(unread, ", "))
		r.cover("On " + name + " these parts could not be read, so the checks that need them were skipped: " + strings.Join(unread, ", ") + ".")
		r.add(Finding{
			Key: "collector/" + name + "/k8s-partial", Host: name, Category: "collector", Severity: bump("medium", h.Criticality, "high"),
			Title:          "The inventory of " + name + " is incomplete: the cluster did not answer everything",
			Detail:         "The pod that reads " + name + " could not read: " + strings.Join(unread, ", ") + ". The checks that need them were skipped, so nothing found there does not mean nothing is there.",
			Recommendation: "Apply deploy/k8s-collector again (kubectl apply -k deploy/k8s-collector): the role it holds may have been changed. Then look at the pod's log: kubectl -n whitehat-collector logs job/<the newest job>.",
			Evidence:       []string{r.snapEv(s, "k8s_version")},
		})
	} else {
		r.check(name, "cluster collection", "pass", "Kubernetes "+ver["git_version"]+", read with GET requests only")
	}

	r.k8sWorkloads(h, s)
	r.k8sServices(h, s)
	r.k8sVolumes(h, s)
	r.k8sAdmins(h, s)
}

func (r *run) k8sWorkloads(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("k8s_pods") || !s.Has("k8s_containers") {
		r.check(h.Name, "pods that reach into the machine", "skip", "the pods were not read")
		return
	}
	ev := []string{r.snapEv(s, "k8s_pods"), r.snapEv(s, "k8s_containers")}
	now := k8sReaches(s)
	var before map[string]*k8sReach
	if p := r.in.Previous[h.Name]; p != nil && p.Platform == collect.K8sPlatform && p.Has("k8s_pods") && p.Has("k8s_containers") {
		before = k8sReaches(p)
	}
	ids := make([]string, 0, len(now))
	for id := range now {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var system []string
	found := 0
	for _, id := range ids {
		w := now[id]
		ways := sortedSet(w.ways)
		facts := map[string]string{"namespace": w.ns, "workload": w.name, "kind": w.kind, "images": listLimit(sortedSet(w.images), 4)}
		if k8sSystem[w.ns] {
			system = append(system, fmt.Sprintf("%s %s", w.kind, w.id()))
			// One of the cluster's own parts is worth a finding of its own
			// only when it was not there at the last collection: a pod added
			// to kube-system is where an intruder would hide one.
			if before == nil || before[id] != nil {
				continue
			}
			found++
			r.add(Finding{
				Key: k8sKey(h.Name, "new-system-pod", w.ns, w.name), Host: h.Name, Category: "containers", Severity: bump("medium", h.Criticality, "high"),
				Title:          fmt.Sprintf("A new %s in %s reaches into the machine: %s", strings.ToLower(w.kind), w.ns, w.name),
				Detail:         fmt.Sprintf("%s %s was not in the inventory before this one. %s is where the cluster's own parts live, and such parts do reach into the machine, so one more is easy to overlook:\n- %s", w.kind, w.id(), w.ns, strings.Join(ways, "\n- ")),
				Recommendation: "If you installed or updated something that adds it (an update of Docker Desktop or of the cluster does), nothing is needed. If not, look at it: kubectl -n " + w.ns + " get pods -o wide, and kubectl -n " + w.ns + " describe pod <name>.",
				Evidence:       ev, Facts: facts,
			})
			continue
		}
		if SevRank(w.sev) < SevRank("medium") {
			continue // an added capability alone, outside the system namespaces
		}
		found++
		r.add(Finding{
			Key: k8sKey(h.Name, "reach", w.ns, w.name), Host: h.Name, Category: "containers", Severity: bump(w.sev, h.Criticality, "high"),
			Title:          fmt.Sprintf("%s %s in the cluster %s reaches into the machine", w.kind, w.id(), h.Name),
			Detail:         "A pod is meant to be shut in. This one is not, so whoever takes over the program in it is on the machine the cluster runs on, not only in the pod:\n- " + strings.Join(ways, "\n- "),
			Recommendation: "If the program does not need this, take it out of the workload's definition (securityContext.privileged, hostPID, hostNetwork, hostPath volumes, capabilities.add). If it does need it, say so with \"I expect this\" and keep its image up to date.",
			Evidence:       ev, Facts: facts,
		})
	}
	if len(system) > 0 {
		r.add(Finding{
			Key: "k8s/" + h.Name + "/system-reach", Host: h.Name, Category: "containers", Severity: "info",
			Title:          fmt.Sprintf("%s of the cluster's own reach into the machine, as such parts do", plural(len(system), "part", "parts")),
			Detail:         "These run in the cluster's own namespaces and need the machine's network, processes or folders to do their work. They are listed so that a change in this list can be seen:\n- " + strings.Join(system, "\n- "),
			Recommendation: "Nothing to do. whitehat reports a new one separately.",
			Evidence:       ev,
		})
	}
	if found == 0 {
		r.check(h.Name, "pods that reach into the machine", "pass", fmt.Sprintf("none outside the cluster's own namespaces (%d there)", len(system)))
	} else {
		r.check(h.Name, "pods that reach into the machine", "fail", plural(found, "workload", "workloads"))
	}
}

func (r *run) k8sServices(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("k8s_services") {
		r.check(h.Name, "services reachable from outside", "skip", "the services were not read")
		return
	}
	ev := r.snapEv(s, "k8s_services")
	found := 0
	for _, svc := range s.Rows("k8s_services") {
		var outside []string
		switch svc["type"] {
		case "NodePort":
			outside = strings.Fields(svc["node_ports"])
		case "LoadBalancer":
			outside = append(strings.Fields(svc["ports"]), strings.Fields(svc["node_ports"])...)
		}
		if svc["external_ips"] != "" {
			outside = append(outside, strings.Fields(svc["ports"])...)
		}
		// A port the owner wrote down as expected for the cluster is left out.
		var open []string
		for _, p := range uniq(outside) {
			num, proto, _ := strings.Cut(p, "/")
			n, _ := strconv.Atoi(num)
			if _, ok := r.in.Charter.Expected(h.Name, n, proto); !ok {
				open = append(open, p)
			}
		}
		if len(open) == 0 {
			continue
		}
		found++
		id := svc["namespace"] + "/" + svc["name"]
		how := "of type " + svc["type"]
		if svc["external_ips"] != "" {
			how += ", with the outside addresses " + svc["external_ips"]
		}
		r.add(Finding{
			Key: k8sKey(h.Name, "service", svc["namespace"], svc["name"]), Host: h.Name, Category: "exposure", Severity: bump("medium", h.Criticality, "high"),
			Title:          fmt.Sprintf("The service %s of the cluster %s can be reached from outside it (%s)", id, h.Name, strings.Join(open, ", ")),
			Detail:         fmt.Sprintf("The service %s is %s, so the cluster opens %s on the machine it runs on. Whether other computers get to it depends on that machine's firewall and, on Docker Desktop, on whether it publishes ports to the network or to this computer only.", id, how, strings.Join(open, ", ")),
			Recommendation: "If only pods of the cluster use it, make it type ClusterIP. If you mean it to be open, add each port to Expected listeners in the charter, with host " + h.Name + ", and it is no longer reported.",
			Evidence:       []string{ev, "charter:expected-listeners"},
			Facts:          map[string]string{"namespace": svc["namespace"], "service": svc["name"], "type": svc["type"], "ports": strings.Join(open, " ")},
		})
	}
	if found == 0 {
		r.check(h.Name, "services reachable from outside", "pass", "none that the charter does not expect")
	} else {
		r.check(h.Name, "services reachable from outside", "fail", plural(found, "service", "services"))
	}
}

func (r *run) k8sVolumes(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("k8s_volumes") {
		r.check(h.Name, "folders of the machine handed to pods", "skip", "the volumes were not read")
		return
	}
	ev := r.snapEv(s, "k8s_volumes")
	var plainVols []string
	deep := 0
	for _, vol := range s.Rows("k8s_volumes") {
		p := vol["host_path"]
		if p == "" {
			continue
		}
		who := "no claim uses it yet"
		if vol["claim"] != "" {
			who = "claimed by " + vol["claim_namespace"] + "/" + vol["claim"]
		}
		if !k8sDeep(p) {
			plainVols = append(plainVols, fmt.Sprintf("%s: %s (%s)", vol["name"], p, who))
			continue
		}
		deep++
		r.add(Finding{
			Key: k8sKey(h.Name, "volume", vol["name"]), Host: h.Name, Category: "containers", Severity: bump("high", h.Criticality, "high"),
			Title:          fmt.Sprintf("The volume %s hands %s of the machine to pods", vol["name"], p),
			Detail:         fmt.Sprintf("The volume %s of the cluster %s is the folder %s of the machine the cluster runs on (%s). From that folder the machine itself can be read or changed, so a pod that mounts this volume is not shut in.", vol["name"], h.Name, p, who),
			Recommendation: "Point the volume at the one folder the pods need, not at a drive or a system folder.",
			Evidence:       []string{ev},
			Facts:          map[string]string{"volume": vol["name"], "path": p},
		})
	}
	if len(plainVols) > 0 {
		sort.Strings(plainVols)
		r.add(Finding{
			Key: "k8s/" + h.Name + "/volumes", Host: h.Name, Category: "containers", Severity: "info",
			Title:          fmt.Sprintf("%s of the cluster %s %s of the machine", plural(len(plainVols), "volume", "volumes"), h.Name, map[bool]string{true: "is a folder", false: "are folders"}[len(plainVols) == 1]),
			Detail:         "Pods that mount these read and write the machine's own files in those folders, and nothing else of it:\n- " + strings.Join(plainVols, "\n- "),
			Recommendation: "Nothing to do if you know each one. The folder whitehat's own pod writes its inventory into is one of them.",
			Evidence:       []string{ev},
		})
	}
	if deep == 0 {
		r.check(h.Name, "folders of the machine handed to pods", "pass", fmt.Sprintf("no drive or system folder (%d ordinary folders)", len(plainVols)))
	} else {
		r.check(h.Name, "folders of the machine handed to pods", "fail", plural(deep, "volume", "volumes"))
	}
}

// k8sOwnAdmins are the holders of cluster-admin every cluster starts with.
var k8sOwnAdmins = map[string]bool{"Group/system:masters": true, "Group/kubeadm:cluster-admins": true}

func (r *run) k8sAdmins(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("k8s_bindings") {
		r.check(h.Name, "who holds cluster-admin", "skip", "the bindings were not read")
		return
	}
	ev := r.snapEv(s, "k8s_bindings")
	found := 0
	seen := map[string]bool{}
	for _, b := range s.Rows("k8s_bindings") {
		if b["role"] != "cluster-admin" {
			continue
		}
		kind, subject := b["subject_kind"], b["subject"]
		who := kind + "/" + subject
		if kind == "ServiceAccount" {
			who = kind + "/" + b["subject_namespace"] + "/" + subject
		}
		if k8sOwnAdmins[who] || seen[who] {
			continue
		}
		seen[who] = true
		sev, what, advice := "medium", "", "If this is your own account, say so with \"I expect this\". If you do not know it, remove the binding: kubectl delete clusterrolebinding "+b["binding"]
		switch {
		case subject == "system:anonymous" || subject == "system:unauthenticated" || subject == "system:authenticated":
			sev = "critical"
			what = "That is everyone who can reach the cluster's API, with or without signing in, depending on the name."
			advice = "Remove the binding now: kubectl delete clusterrolebinding " + b["binding"]
		case kind == "Group" && subject == "system:serviceaccounts:kube-system" && b["binding"] == "docker-for-desktop-binding":
			sev = "low"
			what = "Docker Desktop sets this up itself: every pod in kube-system runs with full rights over the cluster. It is the product's default and not a sign of an attack, but it means a pod there that is taken over owns the cluster."
			advice = "Nothing to do on a cluster for your own use. Do not put your own workloads into kube-system."
		case kind == "ServiceAccount" || strings.HasPrefix(subject, "system:serviceaccounts"):
			sev = "high"
			what = "That is the identity of pods. A pod that runs with it, and is taken over, owns the whole cluster: it can read every secret and start a privileged pod on the machine."
			advice = "Give the workload a role with only the rights it uses, and remove the binding: kubectl delete clusterrolebinding " + b["binding"]
		}
		found++
		r.add(Finding{
			Key: k8sKey(h.Name, "cluster-admin", who), Host: h.Name, Category: "containers", Severity: bump(sev, h.Criticality, "critical"),
			Title:          fmt.Sprintf("%s holds cluster-admin on %s", who, h.Name),
			Detail:         strings.TrimSpace(fmt.Sprintf("The binding %s gives %s the role cluster-admin: every right over everything in the cluster %s. %s", b["binding"], who, h.Name, what)),
			Recommendation: advice,
			Evidence:       []string{ev},
			Facts:          map[string]string{"binding": b["binding"], "subject": who},
		})
	}
	if found == 0 {
		r.check(h.Name, "who holds cluster-admin", "pass", "only the cluster's own administrators")
	} else {
		r.check(h.Name, "who holds cluster-admin", "fail", plural(found, "holder", "holders"))
	}
}

package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

// fakeCluster is an API server that answers the collector's fixed requests
// and notes every request it gets.
type fakeCluster struct {
	mu     sync.Mutex
	seen   []string
	forbid string // a path answered with 403
}

const fakePods = `{"metadata":{"continue":""},"items":[
 {"metadata":{"name":"web-7d9f8b6c5-x2x4z","namespace":"shop","ownerReferences":[{"kind":"ReplicaSet","name":"web-7d9f8b6c5"}]},
  "spec":{"nodeName":"n1","serviceAccountName":"default","hostPID":true,
   "volumes":[{"name":"d","hostPath":{"path":"/var/run/docker.sock"}},{"name":"s","secret":{"secretName":"db"}}],
   "containers":[{"name":"app","image":"example/web:1","env":[{"name":"DB_PASSWORD","value":"hunter2-do-not-keep"}],
    "args":["--token=arg-secret-do-not-keep"],
    "securityContext":{"privileged":true,"capabilities":{"add":["NET_ADMIN"]}},"ports":[{"hostPort":8443,"protocol":"TCP"}]}]},
  "status":{"phase":"Running"}}]}`

func (f *fakeCluster) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("request %s %s with authorization %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == f.forbid {
			http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/version":
			w.Write([]byte(`{"gitVersion":"v1.34.1","platform":"linux/amd64"}`))
		case "/api/v1/nodes":
			// Two pages, to see that the second is asked for.
			if r.URL.Query().Get("continue") == "" {
				w.Write([]byte(`{"metadata":{"continue":"page2"},"items":[{"metadata":{"name":"n1"},"status":{"nodeInfo":{"kubeletVersion":"v1.34.1","osImage":"Docker Desktop"},"conditions":[{"type":"Ready","status":"True"}]}}]}`))
			} else {
				w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"n2"},"status":{}}]}`))
			}
		case "/api/v1/namespaces":
			w.Write([]byte(`{"items":[{"metadata":{"name":"shop","labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}]}`))
		case "/api/v1/pods":
			w.Write([]byte(fakePods))
		case "/api/v1/services":
			w.Write([]byte(`{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"type":"NodePort","clusterIP":"10.0.0.9","ports":[{"port":80,"nodePort":30080,"protocol":"TCP"}]}}]}`))
		case "/api/v1/persistentvolumes":
			w.Write([]byte(`{"items":[{"metadata":{"name":"pv1"},"spec":{"hostPath":{"path":"/run/desktop/mnt/host/c"},"claimRef":{"namespace":"shop","name":"data"},"accessModes":["ReadWriteOnce"]}}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			w.Write([]byte(`{"items":[{"metadata":{"name":"b1"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"deployer","namespace":"shop"},{"kind":"Group","name":"system:masters"}]}]}`))
		default:
			t.Errorf("a request that is not in the pack: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

// account writes what a pod finds in its service account folder.
func account(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for name, b := range map[string][]byte{"token": []byte("test-token\n"), "ca.crt": ca, "namespace": []byte("whitehat-collector")} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestK8sCollect(t *testing.T) {
	f := &fakeCluster{}
	srv := httptest.NewTLSServer(f.handler(t))
	defer srv.Close()
	s, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", Version: "test", AccountDir: account(t, srv), Server: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if s.Platform != K8sPlatform || s.Host != "cluster1" || len(s.Warnings) != 0 {
		t.Fatalf("snapshot: %+v", s)
	}
	for name := range s.Tables {
		if !K8sTables[name] {
			t.Errorf("table %s is not one a cluster's snapshot may hold", name)
		}
	}
	if n := len(s.Rows("k8s_nodes")); n != 2 {
		t.Errorf("nodes: %d, want both pages", n)
	}
	pod := s.First("k8s_pods")
	if pod["workload"] != "web" || pod["kind"] != "Deployment" || pod["host_pid"] != "yes" || pod["host_paths"] != "/var/run/docker.sock" {
		t.Errorf("pod: %v", pod)
	}
	c := s.First("k8s_containers")
	if c["privileged"] != "yes" || c["capabilities"] != "NET_ADMIN" || c["host_ports"] != "8443/tcp" || c["image"] != "example/web:1" {
		t.Errorf("container: %v", c)
	}
	if svc := s.First("k8s_services"); svc["type"] != "NodePort" || svc["node_ports"] != "30080/tcp" {
		t.Errorf("service: %v", svc)
	}
	if v := s.First("k8s_volumes"); v["host_path"] != "/run/desktop/mnt/host/c" || v["claim"] != "data" {
		t.Errorf("volume: %v", v)
	}
	if b := s.Rows("k8s_bindings"); len(b) != 2 || b[0]["subject"] != "deployer" || b[0]["role"] != "cluster-admin" {
		t.Errorf("bindings: %v", b)
	}

	// Nothing a pod's definition can hide a password in reaches the file,
	// and neither does the token.
	path := filepath.Join(t.TempDir(), "c.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{"hunter2", "DB_PASSWORD", "arg-secret", "test-token", "secretName"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the snapshot holds %q", secret)
		}
	}
	if _, err := snapshot.Load(path); err != nil {
		t.Errorf("the snapshot does not load: %v", err)
	}
	// Only the fixed requests were made, all of them GET.
	want := map[string]bool{"GET /version": true}
	for _, q := range K8sPack {
		want["GET "+q.Path] = true
	}
	for _, r := range f.seen {
		if !want[r] {
			t.Errorf("unexpected request %s", r)
		}
	}
	if q := s.First("k8s_info"); q["method"] != "GET" || !strings.Contains(q["requests"], "/api/v1/pods") || strings.Contains(q["requests"], "secrets") {
		t.Errorf("info: %v", q)
	}
}

// A kind the service account may not read is an error on its table, and the
// rest is still collected.
func TestK8sForbidden(t *testing.T) {
	f := &fakeCluster{forbid: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"}
	srv := httptest.NewTLSServer(f.handler(t))
	defer srv.Close()
	s, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", AccountDir: account(t, srv), Server: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if s.Has("k8s_bindings") || !strings.Contains(s.Tables["k8s_bindings"].Error, "refused (403)") || !s.Has("k8s_pods") {
		t.Errorf("tables: bindings %+v", s.Tables["k8s_bindings"])
	}
}

// The token is sent to the cluster's address only: a redirect is not followed,
// plain http is refused, and a certificate the cluster's own CA did not sign
// is refused.
func TestK8sTokenStaysHome(t *testing.T) {
	var got []string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()
	if _, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", AccountDir: account(t, redirect), Server: redirect.URL}); err == nil {
		t.Error("a redirect was followed")
	}
	if len(got) != 0 {
		t.Errorf("the token reached another server: %v", got)
	}
	dir := account(t, redirect)
	if _, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", AccountDir: dir, Server: "http://127.0.0.1:1"}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http: %v", err)
	}
	// A server whose certificate the cluster's CA file does not cover is not
	// trusted. (Every test server has the same certificate, so the CA file
	// is swapped for another one here.)
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), otherCA(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", AccountDir: dir, Server: other.URL, Timeout: 5 * time.Second}); err == nil {
		t.Error("a server with another certificate was trusted")
	}
	if len(got) != 0 {
		t.Errorf("the token reached a server with another certificate: %v", got)
	}
	if _, err := RunK8s(context.Background(), K8sOptions{Host: "Not A Name", AccountDir: dir, Server: other.URL}); err == nil {
		t.Error("a bad host name was accepted")
	}
}

// otherCA is a certificate that signed nothing a test server presents.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another cluster"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestK8sWorkloadNames(t *testing.T) {
	for _, c := range []struct{ pod, ownerKind, owner, kind, name string }{
		{"web-7d9f8b6c5-x2x4z", "ReplicaSet", "web-7d9f8b6c5", "Deployment", "web"},
		{"backup-29384756-abcde", "Job", "backup-29384756", "CronJob", "backup"},
		{"proxy-abcde", "DaemonSet", "proxy", "DaemonSet", "proxy"},
		{"solo", "", "", "Pod", "solo"},
	} {
		m := k8sMeta{Name: c.pod}
		if c.owner != "" {
			json.Unmarshal([]byte(`[{"kind":"`+c.ownerKind+`","name":"`+c.owner+`"}]`), &m.Owners)
		}
		if kind, name := k8sWorkload(m); kind != c.kind || name != c.name {
			t.Errorf("%s: %s %s, want %s %s", c.pod, kind, name, c.kind, c.name)
		}
	}
}

// The inbox takes in a cluster's snapshot of a cluster the charter names, and
// nothing else: not a computer's inventory, not another host's, not a file
// with a table a cluster never has.
func TestK8sInbox(t *testing.T) {
	env := t.TempDir()
	inbox := filepath.Join(env, K8sInbox)
	os.MkdirAll(inbox, 0o750)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mk := func(file, host, platform string, tables ...string) {
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, Platform: platform, CollectedAt: now.Add(-time.Hour), Tables: map[string]snapshot.Table{}}
		for _, tb := range tables {
			s.Tables[tb] = snapshot.Table{Source: "kubernetes-api", Rows: []map[string]string{}}
		}
		if err := s.Save(filepath.Join(inbox, file)); err != nil {
			t.Fatal(err)
		}
	}
	mk("good.json", "cluster1", K8sPlatform, "k8s_pods", "k8s_version")
	mk("pc.json", "pc1", "windows", "listening_ports")             // a computer's inventory, by this door
	mk("as-pc.json", "pc1", K8sPlatform, "k8s_pods")               // a cluster's, under a computer's name
	mk("extra.json", "cluster1", K8sPlatform, "k8s_pods", "users") // a table a cluster never has
	mk("unknown.json", "cluster9", K8sPlatform, "k8s_pods")        // not in the charter
	os.WriteFile(filepath.Join(inbox, "junk.json"), []byte("{"), 0o640)
	os.WriteFile(filepath.Join(inbox, "notes.txt"), []byte("left alone"), 0o640)

	imported, problems := ImportK8s(env, func(h string) bool { return h == "cluster1" }, now)
	if len(imported) != 1 || !strings.HasSuffix(imported[0], "cluster1-20261204T110000Z.json") {
		t.Fatalf("imported: %v", imported)
	}
	if len(problems) != 5 {
		t.Errorf("problems: %v", problems)
	}
	inv, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	if len(inv) != 1 || inv["cluster1"] == nil || inv["cluster1"].Platform != K8sPlatform {
		t.Errorf("inventory: %v", inv)
	}
	left, _ := os.ReadDir(inbox)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	got := strings.Join(names, " ")
	if strings.Contains(got, "good.json") || !strings.Contains(got, "pc.json.refused") || !strings.Contains(got, "notes.txt") || strings.Contains(got, "pc.json ") {
		t.Errorf("inbox afterwards: %s", got)
	}
	// A second pass finds nothing to do, and the refused files stay refused.
	if again, probs := ImportK8s(env, func(h string) bool { return h == "cluster1" }, now); len(again) != 0 || len(probs) != 0 {
		t.Errorf("second pass: %v %v", again, probs)
	}
	// No inbox at all is not a problem.
	if a, p := ImportK8s(t.TempDir(), func(string) bool { return true }, now); a != nil || p != nil {
		t.Errorf("no inbox: %v %v", a, p)
	}
}

// A cluster that never ends its list is cut off, and the snapshot says so.
func TestK8sEndlessList(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Write([]byte(`{"gitVersion":"v1"}`))
			return
		}
		w.Write([]byte(`{"metadata":{"continue":"more"},"items":[]}`))
	}))
	defer srv.Close()
	s, err := RunK8s(context.Background(), K8sOptions{Host: "cluster1", AccountDir: account(t, srv), Server: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings) != len(K8sPack) || !strings.HasPrefix(s.Warnings[0], "k8s-partial: k8s_nodes") {
		t.Errorf("warnings: %v", s.Warnings)
	}
}

// Package sbom writes a software bill of materials for one host from its
// inventory: every program, package, app and container image the collector
// listed, with its version, in the CycloneDX 1.5 JSON form that other tools
// read. Nothing is collected for it; it is another view of the inventory, so
// it is exactly as complete and as fresh as that.
//
// Every name and version is a host's word. They are cleaned of control
// characters and cut to a sane length, and the document is data only: nothing
// in it is run, and whitehat reads none of it back.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// maxComponents bounds one document. A host that lists more is cut, and the
// document says so.
const maxComponents = 50000

type bom struct {
	Format      string      `json:"bomFormat"`
	Spec        string      `json:"specVersion"`
	Serial      string      `json:"serialNumber"`
	Version     int         `json:"version"`
	Metadata    metadata    `json:"metadata"`
	Components  []Component `json:"components"`
	Composition []compose   `json:"compositions"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      []tool     `json:"tools"`
	Component  Component  `json:"component"`
	Properties []property `json:"properties,omitempty"`
}

type tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type compose struct {
	Aggregate string `json:"aggregate"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// Component is one entry of the bill of materials.
type Component struct {
	Type       string     `json:"type"`
	Ref        string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Publisher  string     `json:"publisher,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

func clean(s string) string {
	s = strings.TrimSpace(feeds.Clean(s))
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.ToValidUTF8(s, "")
}

// esc percent-encodes one part of a package URL.
func esc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_', c == '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Components lists what the inventory says is installed on the host, sorted,
// each once. cut says how many were left out because the host listed more
// than a document holds.
func Components(s *snapshot.Snapshot) (out []Component, cut int) {
	seen := map[string]bool{}
	add := func(c Component, kind string) {
		c.Name, c.Version, c.Publisher = clean(c.Name), clean(c.Version), clean(c.Publisher)
		if c.Name == "" {
			return
		}
		c.Ref = kind + ":" + c.Name + "@" + c.Version
		if seen[c.Ref] {
			return
		}
		seen[c.Ref] = true
		c.Properties = append(c.Properties, property{"whitehat:table", kind})
		out = append(out, c)
	}
	osRow := s.First("os_version")
	if n := clean(osRow["name"]); n != "" {
		c := Component{Type: "operating-system", Name: n, Version: osRow["version"]}
		for _, p := range s.Rows("patches") {
			if id := clean(p["hotfix_id"]); id != "" {
				c.Properties = append(c.Properties, property{"whitehat:update", id})
			}
		}
		sort.SliceStable(c.Properties, func(i, j int) bool { return c.Properties[i].Value < c.Properties[j].Value })
		add(c, "os_version")
	}
	for _, p := range s.Rows("programs") {
		add(Component{Type: "application", Name: p["name"], Version: p["version"], Publisher: p["publisher"]}, "programs")
	}
	// Debian's and Ubuntu's packages have the same form; the name of the
	// distribution is part of the package URL.
	distro := strings.ToLower(clean(osRow["platform"]))
	if distro != "ubuntu" {
		distro = "debian"
	}
	for _, p := range s.Rows("deb_packages") {
		if st := p["status"]; st != "" && !strings.Contains(st, "installed") {
			continue
		}
		c := Component{Type: "library", Name: p["name"], Version: p["version"]}
		if n, v := clean(p["name"]), clean(p["version"]); n != "" && v != "" {
			c.PURL = "pkg:deb/" + distro + "/" + esc(strings.ToLower(n)) + "@" + esc(v)
			if a := clean(p["arch"]); a != "" {
				c.PURL += "?arch=" + esc(a)
			}
		}
		add(c, "deb_packages")
	}
	for _, p := range s.Rows("rpm_packages") {
		v := clean(p["version"])
		if r := clean(p["release"]); r != "" {
			v += "-" + r
		}
		c := Component{Type: "library", Name: p["name"], Version: v}
		if n := clean(p["name"]); n != "" && v != "" {
			c.PURL = "pkg:rpm/" + esc(n) + "@" + esc(v)
			if a := clean(p["arch"]); a != "" {
				c.PURL += "?arch=" + esc(a)
			}
		}
		add(c, "rpm_packages")
	}
	for _, p := range s.Rows("homebrew_packages") {
		c := Component{Type: "library", Name: p["name"], Version: p["version"]}
		if n, v := clean(p["name"]), clean(p["version"]); n != "" && v != "" {
			c.PURL = "pkg:brew/" + esc(n) + "@" + esc(v)
		}
		add(c, "homebrew_packages")
	}
	for _, p := range s.Rows("apps") {
		add(Component{Type: "application", Name: p["name"], Version: p["bundle_short_version"], Publisher: p["bundle_identifier"]}, "apps")
	}
	// A phone's apps: the package name and its version code.
	for _, t := range []string{"packages", "system_packages"} {
		for _, p := range s.Rows(t) {
			name := p["name"]
			if name == "" {
				name = p["package"]
			}
			v := p["version_code"]
			if v == "" {
				v = p["version"]
			}
			add(Component{Type: "application", Name: name, Version: v}, t)
		}
	}
	for _, p := range s.Rows("docker_images") {
		name := p["tags"]
		if name == "" {
			name = p["id"]
		}
		add(Component{Type: "container", Name: name, Version: p["id"]}, "docker_images")
	}
	for _, p := range s.Rows("k8s_containers") {
		add(Component{Type: "container", Name: p["image"]}, "k8s_containers")
	}
	// The Go modules compiled into the programs the collector read
	// (internal/built): libraries inside other programs, which no package list
	// names. One module can be inside several programs; each is named.
	type inside struct {
		module, version string
		programs        []string
	}
	mods := map[string]*inside{}
	var order []string
	for _, p := range s.Rows("built_modules") {
		m, v := clean(p["module"]), clean(p["version"])
		if m == "" {
			continue
		}
		k := m + "@" + v
		if mods[k] == nil {
			mods[k] = &inside{module: m, version: v}
			order = append(order, k)
		}
		if prog := clean(p["path"]); prog != "" {
			mods[k].programs = append(mods[k].programs, prog)
		}
	}
	for _, k := range order {
		in := mods[k]
		c := Component{Type: "library", Name: in.module, Version: in.version}
		if in.version != "" {
			// A Go package URL keeps the slashes of the module path and is in
			// lower case.
			parts := strings.Split(strings.ToLower(in.module), "/")
			for i := range parts {
				parts[i] = esc(parts[i])
			}
			if len(parts) > 1 {
				c.PURL = "pkg:golang/" + strings.Join(parts, "/") + "@" + esc(in.version)
			}
		}
		sort.Strings(in.programs)
		for i, prog := range in.programs {
			if i == 0 || prog != in.programs[i-1] {
				c.Properties = append(c.Properties, property{"whitehat:inside", prog})
			}
		}
		add(c, "built_modules")
	}
	for _, p := range s.Rows("built") {
		if v := clean(p["go"]); v != "" {
			add(Component{Type: "library", Name: "Go standard library", Version: v, PURL: "pkg:golang/stdlib@" + esc(strings.TrimPrefix(v, "go")),
				Properties: []property{{"whitehat:inside", clean(p["path"])}}}, "built")
		}
	}
	if v := clean(s.Osquery.Version); v != "" {
		c := Component{Type: "application", Name: "osquery", Version: v, PURL: "pkg:github/osquery/osquery@" + esc(v)}
		if h := strings.ToLower(clean(s.Osquery.SHA256)); len(h) == 64 {
			if _, err := hex.DecodeString(h); err == nil {
				c.Hashes = []hash{{"SHA-256", h}}
			}
		}
		add(c, "osquery")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Ref < out[j].Ref
	})
	if len(out) > maxComponents {
		cut = len(out) - maxComponents
		out = out[:maxComponents]
	}
	return out, cut
}

// CycloneDX renders the host's bill of materials. The same inventory always
// gives the same bytes, so a file changes only when the inventory did. made
// is the program that writes it ("whitehat", its version).
func CycloneDX(s *snapshot.Snapshot, version string) ([]byte, int, error) {
	comps, cut := Components(s)
	if comps == nil {
		comps = []Component{}
	}
	// The serial number is made from the inventory's own hash, in the form of
	// a random UUID, so two documents of one inventory are the same document.
	sum := sha256.Sum256([]byte("whitehat sbom\n" + s.Host + "\n" + s.SHA256 + "\n" + s.CollectedAt.UTC().Format(time.RFC3339)))
	u := sum[:16]
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	b := bom{
		Format: "CycloneDX", Spec: "1.5", Version: 1,
		Serial: fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]),
		Metadata: metadata{
			Timestamp: s.CollectedAt.UTC().Format(time.RFC3339),
			Tools:     []tool{{Vendor: "Tenkai", Name: "whitehat", Version: version}},
			Component: Component{Type: "device", Ref: "host:" + clean(s.Host), Name: clean(s.Host)},
			Properties: []property{
				{"whitehat:platform", clean(s.Platform)},
				{"whitehat:inventory-sha256", s.SHA256},
			},
		},
		Components: comps,
		// What a collector can list is not everything that runs: a program
		// unpacked into a folder is in no list, and of the libraries inside
		// other programs only Go modules are read. The document says so in
		// CycloneDX's own word.
		Composition: []compose{{Aggregate: "incomplete"}},
	}
	if cut > 0 {
		b.Metadata.Properties = append(b.Metadata.Properties, property{"whitehat:left-out", fmt.Sprint(cut)})
	}
	out, err := json.MarshalIndent(b, "", " ")
	if err != nil {
		return nil, 0, err
	}
	return append(out, '\n'), len(comps), nil
}

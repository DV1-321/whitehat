package assess

import (
	"regexp"
	"strconv"
	"strings"
)

// semverCompare orders two semantic versions (v1.2.3, 1.2.3-rc.1,
// v0.0.0-20240101000000-abcdef123456, v2.0.0+incompatible) as the semantic
// versioning rules do. A leading "v" and anything after "+" do not count.
func semverCompare(a, b string) int {
	ac, ap := semverParts(a)
	bc, bp := semverParts(b)
	for i := 0; i < 3; i++ {
		if ac[i] != bc[i] {
			if ac[i] < bc[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1 // a release is later than its pre-releases
	case bp == "":
		return -1
	}
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.ParseUint(as[i], 10, 64)
		bn, berr := strconv.ParseUint(bs[i], 10, 64)
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case aerr == nil:
			return -1 // a number sorts before a word
		case berr == nil:
			return 1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

func semverParts(v string) (core [3]uint64, pre string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	for i, p := range strings.SplitN(v, ".", 3) {
		core[i], _ = strconv.ParseUint(p, 10, 64)
	}
	return core, pre
}

var goToolchainRe = regexp.MustCompile(`^go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?`)

// goToolchainVersion turns a Go compiler's name for itself (go1.22.3,
// go1.23rc1) into the semantic version the advisories for Go's standard
// library use (1.22.3, 1.23.0-rc.1). Empty when the name has another form.
func goToolchainVersion(s string) string {
	m := goToolchainRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return ""
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	v := m[1] + "." + m[2] + "." + patch
	if m[4] != "" {
		v += "-" + m[4] + "." + m[5]
	}
	return v
}

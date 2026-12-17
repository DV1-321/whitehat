package relsign

import (
	"crypto/ed25519"
	"io/fs"
	"strings"
	"testing"
)

const sums = "0000000000000000000000000000000000000000000000000000000000000001  whitehat-setup-1.2.3-windows-amd64.exe\n"

func pair(t *testing.T, name string) (Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Name: name, Pub: pub}, priv
}

func TestVerify(t *testing.T) {
	main, priv := pair(t, "main")
	spare, sparePriv := pair(t, "spare")
	_, other := pair(t, "other")
	keys := []Key{main, spare}
	sign := func(p ed25519.PrivateKey, v string) []byte {
		s, err := Sign(p, v, []byte(sums))
		if err != nil {
			t.Fatal(err)
		}
		return []byte(s)
	}
	good := sign(priv, "1.2.3")
	if who, err := Verify(keys, "1.2.3", []byte(sums), good); err != nil || who != "main" {
		t.Fatalf("a good signature: %q, %v", who, err)
	}
	if who, err := Verify(keys, "1.2.3", []byte(sums), sign(sparePriv, "1.2.3")); err != nil || who != "spare" {
		t.Fatalf("the spare key: %q, %v", who, err)
	}
	renamed := strings.Replace(string(good), "1.2.3", "1.2.4", 1)
	for name, c := range map[string]struct {
		keys    []Key
		version string
		sums    string
		sig     string
	}{
		"another key":                       {keys, "1.2.3", sums, string(sign(other, "1.2.3"))},
		"a changed list":                    {keys, "1.2.3", strings.Replace(sums, "01  ", "02  ", 1), string(good)},
		"a longer list":                     {keys, "1.2.3", sums + "x", string(good)},
		"an older release passed as new":    {keys, "1.2.4", sums, string(good)},
		"an older one with the name mended": {keys, "1.2.4", sums, renamed},
		"no signature":                      {keys, "1.2.3", sums, ""},
		"a web page":                        {keys, "1.2.3", sums, "<html>Not Found</html>"},
		"a cut signature":                   {keys, "1.2.3", sums, string(good[:len(good)-9])},
		"two lines":                         {keys, "1.2.3", sums, string(good) + string(good)},
		"not a version":                     {keys, "1.2.3/../1", sums, string(good)},
		"no keys":                           {nil, "1.2.3", sums, string(good)},
		"an empty key":                      {[]Key{{Name: "x"}}, "1.2.3", sums, string(good)},
		"a very long one":                   {keys, "1.2.3", sums, string(good) + strings.Repeat(" ", MaxBytes)},
	} {
		if who, err := Verify(c.keys, c.version, []byte(c.sums), []byte(c.sig)); err == nil {
			t.Errorf("%s was taken as signed by %s", name, who)
		}
	}
	if _, err := Sign(priv, "1.2.3-dev", []byte(sums)); err == nil {
		t.Error("a build that is no release was signed")
	}
}

func TestPublicKeyFile(t *testing.T) {
	k, _ := pair(t, "main")
	back, err := ParseKey(FormatKey(k))
	if err != nil || back.Name != k.Name || !back.Pub.Equal(k.Pub) {
		t.Errorf("the public key file did not read back: %v", err)
	}
	for _, bad := range []string{"", "x", "whitehat-release-key v1 main ", FormatKey(Key{Name: "../x", Pub: k.Pub}), FormatKey(Key{Name: "x", Pub: k.Pub[:31]}), FormatKey(k) + "more"} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("%q was read as a key", bad)
		}
	}
}

// Every .pub file in the keys folder must be a key, named as its file is: one
// that does not parse would be left out without a word.
func TestCompiledKeys(t *testing.T) {
	files, err := fs.Glob(keyFiles, "keys/*.pub")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		b, err := keyFiles.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ParseKey(string(b))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if f != "keys/"+k.Name+".pub" || seen[string(k.Pub)] {
			t.Errorf("%s holds the key %q, or one that another file holds too", f, k.Name)
		}
		seen[string(k.Pub)] = true
	}
	if len(Keys()) != len(files) {
		t.Errorf("%d key files, %d keys", len(files), len(Keys()))
	}
}

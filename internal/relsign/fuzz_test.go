package relsign

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// Nothing but the list the key signed, for the version it was signed for,
// passes: whatever is put in the signature, the list or the version.
func FuzzVerify(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	keys := []Key{{Name: "test", Pub: key.Public().(ed25519.PublicKey)}}
	const version = "1.2.3"
	sums := []byte("the list\n")
	sig, err := Sign(key, version, sums)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(version, sums, []byte(sig))
	f.Add("1.2.4", sums, []byte(sig))
	f.Add(version, []byte("another list\n"), []byte(sig))
	f.Add(version, sums, []byte("whitehat-release-sig v1 1.2.3 AAAA\n"))
	f.Fuzz(func(t *testing.T, v string, list, s []byte) {
		name, err := Verify(keys, v, list, s)
		if err == nil && (v != version || !bytes.Equal(list, sums) || name != "test") {
			t.Fatalf("taken: version %q, list %q, signature %q", v, list, s)
		}
		if err != nil && name != "" {
			t.Fatal("a name came with an error")
		}
	})
}

func FuzzParseKey(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	f.Add(FormatKey(Key{Name: "main", Pub: key.Public().(ed25519.PublicKey)}))
	f.Add("whitehat-release-key v1 main AAAA")
	f.Fuzz(func(t *testing.T, text string) {
		k, err := ParseKey(text)
		if err != nil {
			return
		}
		if !ValidName(k.Name) || len(k.Pub) != ed25519.PublicKeySize {
			t.Fatalf("taken: %+v", k)
		}
		if again, err := ParseKey(FormatKey(k)); err != nil || again.Name != k.Name || !again.Pub.Equal(k.Pub) {
			t.Fatalf("not the same key when written and read: %v", err)
		}
	})
}

package lockedkey

import (
	"errors"
	"strings"
	"testing"
)

func TestLockedKey(t *testing.T) {
	const pass = "a long enough passphrase"
	k, file, err := New("main", pass)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(file), pass) {
		t.Fatal("the passphrase is in the key file")
	}
	name, priv, err := Open(file, pass)
	if err != nil || name != "main" || !k.Pub.Equal(priv.Public()) {
		t.Fatalf("the key did not open: %q %v", name, err)
	}
	if _, _, err := Open(file, pass+"x"); !errors.Is(err, ErrPassphrase) {
		t.Errorf("another passphrase: %v", err)
	}
	if _, _, err := Open([]byte(strings.Replace(string(file), `"main"`, `"other"`, 1)), pass); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a renamed key file: %v", err)
	}
	if _, _, err := Open([]byte("{}"), pass); err == nil {
		t.Error("an empty object opened")
	}
	if _, _, err := New("main", "short"); err == nil {
		t.Error("a short passphrase was taken")
	}
	if _, _, err := New("../main", pass); err == nil {
		t.Error("a path was taken as a name")
	}
}

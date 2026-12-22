package lastread

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileIsReadAgainOnlyWhenItChanged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	reads := 0
	get := func() string {
		s, err := File(p, func(b []byte) (string, error) { reads++; return string(b), nil })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	os.WriteFile(p, []byte("one"), 0o600)
	first, second := get(), get()
	if first != "one" || second != "one" || reads != 1 {
		t.Fatalf("read %d times", reads)
	}
	os.WriteFile(p, []byte("longer"), 0o600)
	if get() != "longer" || reads != 2 {
		t.Fatalf("the change was not noticed (%d reads)", reads)
	}
	// Another kind of value from the same file is its own entry.
	if n, _ := File(p, func(b []byte) (int, error) { return len(b), nil }); n != 6 {
		t.Fatalf("got %d", n)
	}
	Forget()
	if get() != "longer" || reads != 3 {
		t.Fatalf("after Forget: %d reads", reads)
	}
	if _, err := File(filepath.Join(t.TempDir(), "none"), func(b []byte) (string, error) { return "", nil }); err == nil {
		t.Fatal("a missing file gave no error")
	}
}

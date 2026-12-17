package decoy

import (
	"strings"
	"testing"
)

// The list of decoys says what "decoy remove" deletes with administrator
// rights: a list that is taken names only what whitehat itself writes.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`[{"path":"C:\\Users\\a\\passwords.txt","sha256":"x"}]`))
	f.Add([]byte(`[{"path":"/home/a/../../etc/passwd"}]`))
	f.Add([]byte(`[{"kind":"account","name":"svc_backup"},{"kind":"audit-policy","name":"x"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, err := parse("list", b)
		if err != nil {
			if recs != nil {
				t.Fatal("records came with an error")
			}
			return
		}
		if len(recs) > MaxDecoys {
			t.Fatalf("%d records", len(recs))
		}
		for _, r := range recs {
			switch r.kind() {
			case KindFile:
				if r.Path == "" || strings.HasPrefix(r.Path, `\\`) || strings.HasPrefix(r.Path, "//") || strings.ContainsAny(r.Path, "\x00\r\n") {
					t.Fatalf("file %q", r.Path)
				}
				for _, part := range strings.FieldsFunc(r.Path, func(c rune) bool { return c == '/' || c == '\\' }) {
					if part == ".." {
						t.Fatalf("file %q", r.Path)
					}
				}
			case KindAccount:
				if !accountName(r.Name) {
					t.Fatalf("account %q", r.Name)
				}
			case KindAuditPolicy:
			default:
				t.Fatalf("kind %q", r.Kind)
			}
		}
	})
}

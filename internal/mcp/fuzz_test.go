package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"testing"
	"time"
)

// Whatever an AI client sends, each answer is one JSON-RPC object on one
// line, and the environment folder stays as it was.
func FuzzServe(f *testing.F) {
	for _, l := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"x"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup","arguments":{"key":"k8s/cluster1/x","lookup":"port","arg":"1"}}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"case","arguments":{"id":"../../x"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"finding","arguments":{"key":["a"]}}}`,
		`[]`, `{"jsonrpc":"2.0","method":"x"}`,
	} {
		f.Add([]byte(l))
	}
	env := testEnv(f, "read")
	before := tree(f, env)
	s := &Server{Env: env, Data: filepath.Join(env, "no-data"), Version: "test", Now: func() time.Time { return now }}
	f.Fuzz(func(t *testing.T, line []byte) {
		var out bytes.Buffer
		if err := s.Serve(context.Background(), bytes.NewReader(append(line, '\n')), &out); err != nil {
			t.Fatal(err)
		}
		for _, l := range bytes.Split(bytes.TrimRight(out.Bytes(), "\n"), []byte("\n")) {
			var r struct {
				JSONRPC string `json:"jsonrpc"`
			}
			if len(l) > 0 && (json.Unmarshal(l, &r) != nil || r.JSONRPC != "2.0") {
				t.Fatalf("answered %q", l)
			}
		}
		if after := tree(t, env); !maps.Equal(after, before) {
			t.Fatalf("the folder changed:\n%v\n%v", before, after)
		}
	})
}

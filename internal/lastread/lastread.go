// Package lastread remembers what a file said the last time it was read, for the
// programs that stay up (the page, the live watch) and ask for the same
// hundreds of files again and again. A file is read again only when its size
// or its time changed. What was remembered is let go after ten minutes
// without a question, so a page nobody looks at holds no memory.
package lastread

import (
	"fmt"
	"os"
	"sync"
	"time"
)

type entry struct {
	size int64
	mod  time.Time
	v    any
	err  error
}

const idle = 10 * time.Minute

var (
	mu    sync.Mutex
	files = map[string]entry{}
	sweep *time.Timer
)

// File is decode of the bytes of path, from memory when the file is as it
// was. The value is shared between callers: a caller that changes what it
// was given must copy it first.
func File[T any](path string, decode func([]byte) (T, error)) (T, error) {
	var zero T
	fi, err := os.Stat(path)
	if err != nil {
		return zero, err
	}
	key := fmt.Sprintf("%s\x00%T", path, zero)
	mu.Lock()
	defer mu.Unlock()
	if sweep == nil {
		sweep = time.AfterFunc(idle, Forget)
	} else {
		sweep.Reset(idle)
	}
	if e, ok := files[key]; ok && e.size == fi.Size() && e.mod.Equal(fi.ModTime()) {
		v, _ := e.v.(T)
		return v, e.err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return zero, err
	}
	v, err := decode(b)
	files[key] = entry{size: fi.Size(), mod: fi.ModTime(), v: v, err: err}
	return v, err
}

// Forget lets go of everything remembered.
func Forget() {
	mu.Lock()
	defer mu.Unlock()
	files = map[string]entry{}
}

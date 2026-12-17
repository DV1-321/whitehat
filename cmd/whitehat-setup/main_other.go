//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "whitehat-setup is for Windows. On Linux and macOS run: sudo ./whitehat install")
	os.Exit(1)
}

//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "whitehat-setup is for Windows. On Linux use scripts/install-whitehat.sh.")
	os.Exit(1)
}

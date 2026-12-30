//go:build !windows

package main

func unseen() bool { return false }

func boxForAll(title, text string) {}

func showBox(title, text string) {}

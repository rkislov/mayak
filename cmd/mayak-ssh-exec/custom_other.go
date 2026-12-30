//go:build !linux

package main

func resolveCustom(name, line string) (string, []string, bool) { return "", nil, false }

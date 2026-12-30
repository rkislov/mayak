package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/mayak/internal/localuser"
)

func TestLocalInit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	const password = "test stdin with spaces "
	args := []string{"-file", path, "-user", "admin"}
	run := func(args []string, line string) error {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := w.WriteString(line); err != nil {
			t.Fatal(err)
		}
		w.Close()
		var output bytes.Buffer
		err = localInit(args, r, &output)
		if output.Len() != 0 || err != nil && strings.Contains(err.Error(), password) {
			t.Fatal("password input should be silent")
		}
		return err
	}
	for _, invalid := range [][]string{nil, args[:2], append(args, password), append(args, "-password", password)} {
		if run(invalid, password) == nil {
			t.Fatal("invalid command line accepted")
		}
	}
	for _, input := range []string{"", "\n", "short\n", password + "\nextra\n", strings.Repeat("x", 73) + "\r\n"} {
		if run(args, input) == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if err := run(args, password+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := run(args, "another password\n"); !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote existing administrator", err)
	}
	s, err := localuser.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := s.Verify("admin", password); !ok || !u.Admin {
		t.Fatal("password changed during initialization")
	}
}

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/rkislov/mayak/internal/localuser"
	"golang.org/x/term"
)

const localUsage = "mayakctl local-init -file /absolute/users.json -user admin"

func localInit(args []string, in *os.File, prompts io.Writer) error {
	fs := flag.NewFlagSet("local-init", flag.ContinueOnError)
	// Malformed command lines may contain a password. Do not echo them.
	fs.SetOutput(io.Discard)
	path := fs.String("file", "", "файл локальных пользователей")
	user := fs.String("user", "", "первый администратор")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *path == "" || *user == "" {
		return errors.New(localUsage)
	}
	var password []byte
	var err error
	if fd := int(in.Fd()); term.IsTerminal(fd) {
		read := func(prompt string) ([]byte, error) {
			fmt.Fprint(prompts, prompt)
			line, err := term.ReadPassword(fd)
			fmt.Fprintln(prompts)
			return line, err
		}
		password, err = read("Пароль администратора (12–72 байта) > ")
		defer clear(password)
		if err != nil {
			return err
		}
		repeat, err := read("Повторите пароль > ")
		defer clear(repeat)
		if err != nil {
			return err
		}
		if !bytes.Equal(password, repeat) {
			return errors.New("пароли не совпадают")
		}
	} else {
		// 72 bytes plus CRLF and one byte to detect overlong input.
		password, err = io.ReadAll(io.LimitReader(in, 75))
		defer clear(password)
		if err != nil {
			return err
		}
		if bytes.HasSuffix(password, []byte("\n")) {
			password = bytes.TrimSuffix(password[:len(password)-1], []byte("\r"))
		}
	}
	return localuser.Init(*path, *user, string(password))
}

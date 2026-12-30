package sshgate

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	for _, p := range []Policy{
		{Mode: "typo"}, {Mode: "interactive", Deny: []string{"id"}}, {Allow: []string{"uname"}},
		{Mode: "controlled"}, {Mode: "controlled", Allow: []string{"sh"}},
		{Alert: []string{"id;uname"}}, {Alert: []string{"../id"}}, {Alert: []string{"id", "id"}},
		{Alert: []string{strings.Repeat("x", 65)}},
	} {
		if p.Validate() == nil {
			t.Fatalf("accepted invalid policy %+v", p)
		}
	}
	if err := (Policy{Mode: "controlled", Allow: []string{"id"}, Deny: []string{"id"}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestInteractiveAudit(t *testing.T) {
	f := newTarget(t, "password")
	f.Policy = &Policy{Alert: []string{"uname"}}
	var events []Event
	f.Audit = func(e Event) error { events = append(events, e); return nil }
	s, err := Open(t.Context(), f.Target, 80, 25)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f.Policy.Alert[0] = "changed"
	var greeting [1]byte
	if _, err := io.ReadFull(s, greeting[:]); err != nil {
		t.Fatal(err)
	}
	if err := s.Resize(101, 38); err != nil {
		t.Fatal(err)
	}
	f.wantSize(t, 80, 25)
	f.wantSize(t, 101, 38)
	input := "\x1b[32muser@host$ \x1b[0m/usr/bin/uname -a\r\n"
	if _, err := io.WriteString(s, input); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(s)
	if err != nil || string(data) != input {
		t.Fatalf("read: %q, %v", data, err)
	}
	if code, err := s.Wait(); err != nil || code != 23 {
		t.Fatalf("status: %d %v", code, err)
	}
	if err := f.wait(t); err != nil {
		t.Fatal(err)
	}
	var recorded bytes.Buffer
	var inputBytes, guesses int
	var sizes [][2]int
	for _, e := range events {
		switch e.Kind {
		case "input":
			if len(e.Bytes) > 0 || e.Command != "" {
				t.Fatal("input captured")
			}
			inputBytes += e.Code
		case "resize":
			sizes = append(sizes, [2]int{e.Cols, e.Rows})
		case "output":
			recorded.Write(e.Bytes)
		case "command":
			guesses++
			if e.Status != "guessed" || e.Command != "uname -a" || e.Rule != "uname" {
				t.Fatalf("guess: %+v", e)
			}
		}
	}
	last := events[len(events)-1]
	if inputBytes != len(input) || guesses != 1 || recorded.String() != "!"+input || last.Kind != "exit" || last.Code != 23 ||
		len(sizes) != 2 || sizes[0] != [2]int{80, 25} || sizes[1] != [2]int{101, 38} {
		t.Fatalf("events: %+v", events)
	}
}

func TestNoHiddenInputInAudit(t *testing.T) {
	var guessed []string
	s := &Shell{audit: func(e Event) error {
		if strings.Contains(string(e.Bytes)+e.Command, "secret-input") {
			t.Fatal("hidden input captured")
		}
		if e.Kind == "command" {
			guessed = append(guessed, e.Command)
		}
		return nil
	}}
	output := func(p string) {
		if err := s.record(Event{Kind: "output", Bytes: []byte(p)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	input := func(p string) {
		if err := s.record(Event{Kind: "input", Code: len(p)}, []byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	output("Password: ")
	input("secret-input\r")
	output("\r\n")
	output("\x1b]0;title\x07user@host$ \x1b[3")
	output("3msu")
	input("secret-input\r")
	output("dd\bo --password=visible-value\x1b[0m\r\n")
	if len(guessed) != 1 || guessed[0] != "sudo [скрыто]" {
		t.Fatalf("guessed: %v", guessed)
	}
}

func TestAuditFailureStopsSession(t *testing.T) {
	for _, kind := range []string{"resize", "output", "input", "exit"} {
		t.Run(kind, func(t *testing.T) {
			want := errors.New("audit unavailable")
			f := newTarget(t, "password")
			f.Audit = func(e Event) error {
				if e.Kind == kind {
					return want
				}
				return nil
			}
			s, err := Open(t.Context(), f.Target, 80, 24)
			if kind == "resize" {
				if !errors.Is(err, want) {
					t.Fatalf("initial resize: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var b [1]byte
			n, _ := s.Read(b[:])
			if kind == "output" && n != 0 {
				t.Fatal("unaudited output reached client")
			}
			if kind == "input" {
				if n, err := s.Write([]byte("blocked")); n != 0 || !errors.Is(err, want) {
					t.Fatalf("write: %d %v", n, err)
				}
			}
			if kind == "exit" {
				s.CloseWrite()
				io.Copy(io.Discard, s)
			}
			if code, err := s.Wait(); code != 255 || !errors.Is(err, want) {
				t.Fatalf("wait: %d %v", code, err)
			}
		})
	}
}

func TestGuessedArguments(t *testing.T) {
	for line, want := range map[string]string{
		"user@host:/tmp$ ls -la /var/log": "ls -la /var/log",
		"[user@host ~]# git status":       "git status",
		"❯ /usr/bin/printf 'проверка'":    "printf 'проверка'",
		"printf 'два  пробела'":           "printf 'два  пробела'",
		"echo hello > file":               "echo hello > file",
		"cat .ssh/id_rsa":                 "cat [скрыто]",
		"user@host$":                      "", "Password: ": "", "$ ": "",
		"date -Is":      "date -Is",
		"uptime -p":     "uptime -p",
		"ghp_mockToken": "",
		"VAR=value ls":  "",
	} {
		if _, got := guess(line); got != want {
			t.Errorf("%q => %q, want %q", line, got, want)
		}
	}
	for _, line := range []string{
		"login demo", "bearer value", "ssh -i path", "sudo -S command", "mysql -pvalue",
		"curl -u user:value", "foo --password value", "printf 'пароль value'",
		"tool --token value", "cli --AUTH value", "git clone https://name:value@example.test/repo",
		"git -c data=value", "helper -pvalue", "export VAR=value", "cli --key value",
		"echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "printf 'Authorization: Basic value'",
		"printf test;curl -u user:value", "echo $VAR", "echo 'api_token=value'",
	} {
		if name, got := guess(line); name == "" || got != name+" [скрыто]" {
			t.Errorf("failed to mask %q => %q", line, got)
		}
	}
}

func TestGuessedCommandAuditFailure(t *testing.T) {
	want := errors.New("command log full")
	f := newTarget(t, "password")
	f.Audit = func(e Event) error {
		if e.Kind == "command" {
			return want
		}
		return nil
	}
	s, err := Open(t.Context(), f.Target, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var greeting [1]byte
	if _, err := io.ReadFull(s, greeting[:]); err != nil {
		t.Fatal(err)
	}
	io.WriteString(s, "$ git status\r")
	s.CloseWrite()
	data, _ := io.ReadAll(s)
	if len(data) != 0 {
		t.Fatal("output forwarded despite command audit error")
	}
	if code, err := s.Wait(); code != 255 || !errors.Is(err, want) {
		t.Fatalf("status: %d %v", code, err)
	}
}

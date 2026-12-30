package sshgate

import (
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rkislov/mayak/internal/sshgate/operation"
)

type Policy struct {
	ChatApproval    bool              `json:"chatApproval"`
	RequireObserver bool              `json:"requireObserver"`
	Approval        []string          `json:"approval"`
	Catalog         operation.Catalog `json:"catalog"`
	Mode            string            `json:"mode"`
	Allow           []string          `json:"allow"`
	Deny            []string          `json:"deny"`
	Alert           []string          `json:"alert"`
}

var commandName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}$`)

func (p Policy) NeedsReview() bool { return p.RequireObserver || p.ChatApproval }
func (p Policy) Validate() error {
	if p.RequireObserver && p.ChatApproval {
		return errors.New("ssh: choose one admission policy")
	}
	switch p.Mode {
	case "", "interactive":
		if len(p.Allow)+len(p.Deny)+len(p.Catalog)+len(p.Approval) != 0 {
			return errors.New("ssh: allow and deny require controlled mode")
		}
	case "controlled":
		for _, name := range p.Approval {
			if !p.NeedsReview() || !slices.Contains(p.Allow, name) || slices.Contains(p.Deny, name) {
				return errors.New("ssh: approval requires review and a permitted operation")
			}
		}
		if err := p.Catalog.Validate(); err != nil {
			return err
		}
		if len(p.Allow) == 0 {
			return errors.New("ssh: controlled mode requires allowed operations")
		}
		for _, name := range p.Allow {
			if len(p.Catalog.Lookup(name).Variants) == 0 {
				return errors.New("ssh: unknown operation")
			}
		}
	default:
		return errors.New("ssh: invalid policy mode")
	}
	return ValidateNames(p.Allow, p.Deny, p.Alert, p.Approval)
}

// ValidateNames checks syntax and limits without revalidating an entire
// server catalog for each user and group that references it.
func ValidateNames(lists ...[]string) error {
	for _, list := range lists {
		if len(list) > 128 {
			return errors.New("ssh: too many rules")
		}
		seen := make(map[string]bool)
		for _, name := range list {
			if !commandName.MatchString(name) || seen[name] {
				return errors.New("ssh: invalid or duplicate command name")
			}
			seen[name] = true
		}
	}
	return nil
}

// Event is delivered synchronously. Bytes contains output only. Input events
// report a byte count in Code and never contain the client's keystrokes.
type Event struct {
	Kind    string `json:"kind"`
	Command string `json:"command,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Status  string `json:"status,omitempty"`
	Bytes   []byte `json:"bytes,omitempty"`
	Cols    int    `json:"cols,omitempty"`
	Rows    int    `json:"rows,omitempty"`
	Code    int    `json:"code,omitempty"`
}

// record serializes all callbacks, including stdout/stderr and resize. A
// rejected event is terminal and no later callback can restart transmission.
func (s *Shell) record(e Event, input []byte) error {
	if s.audit == nil {
		return nil
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditErr != nil {
		return s.auditErr
	}
	if s.auditDone {
		return io.ErrClosedPipe
	}
	s.auditDone = e.Kind == "exit" && e.Command == ""
	err := s.audit(e)
	if err == nil && s.policy.Mode != "controlled" {
		switch e.Kind {
		case "input":
			// Only count line boundaries. A password typed with echo off
			// never becomes part of a reconstructed command.
			for _, c := range input {
				if (c == '\r' || (c == '\n' && !s.echo.inputCR)) && s.echo.pending < 64 {
					s.echo.pending++
				}
				s.echo.inputCR = c == '\r'
			}
		case "output":
			err = s.echo.consume(e.Bytes, func(line string) error {
				name, command := guess(line)
				if name == "" {
					return nil
				}
				return s.audit(Event{Kind: "command", Status: "guessed", Command: command, Rule: s.alert(name)})
			})
		}
	}
	if err != nil {
		s.auditErr = err
		s.Close()
	}
	return err
}

func (s *Shell) alert(name string) string {
	if slices.Contains(s.policy.Alert, name) {
		return name
	}
	return ""
}

type terminalOutput struct {
	shell *Shell
	dest  *io.PipeWriter
}

func (w *terminalOutput) Write(p []byte) (int, error) {
	s := w.shell
	if s.audit != nil {
		// Preserve the same output ordering on the wire and in the recording.
		s.outputMu.Lock()
		defer s.outputMu.Unlock()
		if err := s.record(Event{Kind: "output", Bytes: bytes.Clone(p)}, nil); err != nil {
			return 0, err
		}
	}
	return w.dest.Write(p)
}

// Echo recovery is intentionally approximate. Bound the partial line even on
// full-screen or binary terminal traffic. Strip CSI and OSC escape sequences
// across packet boundaries and handle ordinary line-editor backspaces.
type echoTracker struct {
	line              []byte
	pending           int
	inputCR, outputCR bool
	state             byte
	overflow          bool
}

func (e *echoTracker) consume(data []byte, emit func(string) error) error {
	for _, c := range data {
		switch e.state {
		case 1:
			e.state = 0
			switch c {
			case '[':
				e.state = 2
			case ']':
				e.state = 3
			}
			continue
		case 2:
			if c >= 0x40 && c <= 0x7e {
				e.state = 0
			}
			continue
		case 3, 4:
			switch {
			case c == 7 || (c == '\\' && e.state == 4):
				e.state = 0
			case c == 27:
				e.state = 4
			default:
				e.state = 3
			}
			continue
		}
		if c == '\n' && e.outputCR {
			e.outputCR = false
			continue
		}
		e.outputCR = c == '\r'
		switch c {
		case 27:
			e.state = 1
		case '\r', '\n':
			if e.pending > 0 {
				e.pending--
				if !e.overflow {
					if err := emit(string(e.line)); err != nil {
						return err
					}
				}
			}
			e.line = e.line[:0]
			e.overflow = false
		case '\b', 127:
			_, n := utf8.DecodeLastRune(e.line)
			e.line = e.line[:len(e.line)-n]
		default:
			if len(e.line) >= 512 {
				e.overflow = true
			} else if c >= ' ' || c == '\t' {
				e.line = append(e.line, c)
			}
		}
	}
	return nil
}

// Treat a prompt as a prefix only: a redirect later in a command is not
// a prompt. Recognize common shell and bracketed Linux prompts.
var promptPrefix = regexp.MustCompile(`^(?:\[[^\]]+\]|[^\s]*)[$#>%❯][ \t]+`)

// These are search hints, never authorization decisions. If a command or
// any argument looks sensitive, suppress the entire argument list so an
// adjacent value, quoted value or second command cannot escape masking.
var sensitiveProgram = regexp.MustCompile(`(?i)^(?:` +
	`su|sudo|doas|passwd|chpasswd|login|kinit|kpasswd|ssh.*|scp|sftp|ftp|curl|wget|git-credential.*|` +
	`mysql.*|mariadb.*|psql|mongo.*|redis-cli|env|export|set|setenv|printenv|read|openssl|gpg.*|` +
	`keytool|security|vault|docker|podman|kubectl|aws|az|gcloud|base64|bash|dash|sh|zsh|eval|` +
	`auth|token|password|secret|bearer|basic|cookie|пароль|токен)$`)

var sensitiveArg = regexp.MustCompile(`(?i)pass(?:w(?:or)?d)?|secret|token|auth|bearer|basic\s|cookie|credential|` +
	`private|key|cert|id_(?:rsa|dsa|ecdsa|ed25519)|\.pem|парол|ключ|токен|секрет|[a-z0-9_+-]{32,}|` +
	`(?:^|\s)-[pukih]|(?:^|\s)--(?:login|user|header|pin)|(?:^|\s)login(?:\s|$)`)

var tokenLike = regexp.MustCompile(`(?i)^(?:gh[pousr]_|glpat-|xox[baprs]-|akia[A-Z0-9]{16}|sk-|eyJ.*\.|[a-z0-9_+-]{32,})`)

func guess(line string) (string, string) {
	line = strings.TrimSpace(promptPrefix.ReplaceAllString(strings.TrimSpace(line), ""))
	if !utf8.ValidString(line) {
		return "", ""
	}
	fields := strings.Fields(line)
	if len(fields) == 0 || strings.ContainsAny(fields[0], ":=@") {
		return "", ""
	}
	name := path.Base(fields[0])
	if !commandName.MatchString(name) || tokenLike.MatchString(name) {
		return "", ""
	}
	args := strings.TrimSpace(line[len(fields[0]):])
	if args == "" {
		return name, name
	}
	if _, _, ok := operation.Parse(name + " " + args); ok {
		return name, name + " " + args
	}
	if sensitiveProgram.MatchString(name) || strings.ContainsAny(args, "=@;|&$\x60\\") || sensitiveArg.MatchString(args) {
		return name, name + " [скрыто]"
	}
	return name, name + " " + args
}

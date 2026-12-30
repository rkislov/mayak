package sshgate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/sshgate/operation"
)

var errExecutor = errors.New("ssh: operation executor unavailable")

type controller struct {
	results io.Reader
	input   chan []byte
	eof     bool // guarded by Shell.inputMu
}

func (s *Shell) startExecutor() error {
	out, err := s.session.StdoutPipe()
	if err != nil {
		return err
	}
	// The exec request is constant. No PTY, environment, client command or
	// fallback shell can reach the target. An accepted request alone does
	// not prove the executable exists, so require a protocol greeting.
	if err := s.session.Start(operation.Executor); err != nil {
		return errExecutor
	}
	var greeting [len(operation.Greeting)]byte
	if _, err := io.ReadFull(out, greeting[:]); err != nil {
		return errExecutor
	}
	switch string(greeting[:]) {
	case operation.Greeting:
	case operation.LegacyGreeting:
		for _, name := range s.policy.Allow {
			if !operation.Legacy(name) && !slices.Contains(s.policy.Deny, name) {
				return errExecutor
			}
		}
	default:
		return errExecutor
	}
	s.control = &controller{results: out, input: make(chan []byte, 8)}
	return nil
}

// Bound queued keystrokes while a slow operation or terminal blocks the menu.
func (c *controller) write(s *Shell, p []byte) (int, error) {
	if c.eof {
		return 0, io.ErrClosedPipe
	}
	n := 0
	for n < len(p) {
		end := min(len(p), n+4096)
		select {
		case c.input <- bytes.Clone(p[n:end]):
			n = end
		case <-s.closed:
			return n, io.ErrClosedPipe
		case <-s.done:
			return n, io.ErrClosedPipe
		}
	}
	return n, nil
}

const prompt = "mayak> "

func (c *controller) serve(s *Shell, out io.Writer) error {
	finished := make(chan error, 1)
	go func() { finished <- s.session.Wait() }()
	var menu strings.Builder
	for _, name := range s.policy.Allow {
		if !slices.Contains(s.policy.Deny, name) {
			label := ""
			if slices.Contains(s.policy.Approval, name) {
				label = "  · по согласованию"
			}
			menu.WriteString("  " + s.policy.Catalog.Lookup(name).Usage() + label + "\r\n")
		}
	}
	banner := "Для вашей учётной записи нет разрешённых операций. Выход — exit.\r\n" + prompt
	if menu.Len() > 0 {
		banner = "Разрешённые операции\r\n" + menu.String() + "Введите операцию и нажмите Enter. Ввод скрыт до проверки. Выход — exit.\r\n" + prompt
	}
	if _, err := io.WriteString(out, banner); err != nil {
		return err
	}
	var line []byte
	var invalid, cr bool
loop:
	for {
		select {
		case <-s.closed:
			return io.ErrClosedPipe
		case <-finished:
			return errExecutor
		case data, ok := <-c.input:
			if !ok {
				break loop
			} // never submit a partial line on EOF
			for _, b := range data {
				if cr && b == '\n' {
					cr = false
					continue
				}
				cr = b == '\r'
				switch b {
				case 4:
					break loop
				case 3, 21: // Ctrl+C or Ctrl+U clears the partial operation.
					line, invalid = line[:0], false
					if _, err := io.WriteString(out, "\r\n"+prompt); err != nil {
						return err
					}
				case 8, 127:
					if len(line) > 0 {
						line = line[:len(line)-1]
					}
				case '\n', '\r':
					cmd := strings.Trim(string(line), " \t")
					if !invalid && cmd == "exit" {
						break loop
					}
					if invalid || cmd != "" {
						if err := c.process(s, out, cmd, invalid); err != nil {
							return err
						}
					} else if _, err := io.WriteString(out, "\r\n"); err != nil {
						return err
					}
					line, invalid = line[:0], false
					if _, err := io.WriteString(out, prompt); err != nil {
						return err
					}
				default:
					if len(line) >= operation.MaxLine || (b != '\t' && (b < ' ' || b > '~')) {
						invalid = true // never execute a prefix or suffix of a malformed request
					} else if !invalid {
						line = append(line, b)
					}
				}
			}
		}
	}
	if err := s.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err := s.in.Close(); err != nil {
		return err
	}
	return <-finished
}

func (p Policy) decide(line string, invalid bool) Event {
	denied := Event{Kind: "denied", Command: "[скрыто]", Rule: "invalid-arguments", Status: "denied"}
	words := strings.Fields(line)
	if invalid || len(words) == 0 {
		return denied
	}
	name := words[0]
	// Approved argument types are safe to index even for a denied
	// operation. Never retain arbitrary arguments from rejected input.
	_, _, approved := p.Catalog.Match(line)
	if _, _, safe := operation.Catalog(nil).Match(line); safe || approved {
		denied.Command = strings.Join(words, " ")
	} else if commandName.MatchString(name) && !tokenLike.MatchString(name) && !sensitiveArg.MatchString(name) {
		denied.Command = name
		if len(words) > 1 {
			denied.Command += " [скрыто]"
		}
	}
	switch {
	case slices.Contains(p.Deny, name):
		denied.Rule = "deny:" + name
	case !slices.Contains(p.Allow, name):
		denied.Rule = "not-allowed"
	default:
		if approved {
			return Event{Kind: "command", Command: strings.Join(words, " "), Status: "allowed"}
		}
	}
	return denied
}

// CheckCommand is the side-effect-free decision used by both the strict
// terminal and historical evaluation. Approval is an obligation, never a grant.
func (p Policy) CheckCommand(line string, invalid bool) (Event, bool) {
	e := p.decide(line, invalid)
	if e.Kind != "command" {
		return e, false
	}
	name, _, _ := strings.Cut(e.Command, " ")
	e.Rule = p.alert(name)
	return e, slices.Contains(p.Approval, name)
}

func (c *controller) process(s *Shell, out io.Writer, line string, invalid bool) error {
	e, approval := s.policy.CheckCommand(line, invalid)
	if approval {
		if _, err := io.WriteString(out, "Ожидание согласования · "+e.Command+"\r\n"); err != nil {
			return err
		}
		allowed, err := s.approve(e.Command, s.closed)
		if err != nil {
			return err
		}
		if !allowed {
			e.Kind, e.Status, e.Rule = "denied", "denied", "approval-denied"
		}
	}
	if err := s.record(e, nil); err != nil {
		return err
	}
	if e.Kind == "denied" {
		reason := "Операция запрещена политикой."
		if e.Rule == "approval-denied" {
			reason = "Согласование не получено. Команда не выполнена."
		}
		if e.Rule == "invalid-arguments" {
			reason = "Недопустимые параметры операции."
		}
		_, err := io.WriteString(out, "\r\n"+reason+"\r\n")
		return err
	}
	if _, err := io.WriteString(out, e.Command+"\r\n"); err != nil {
		return err
	}
	if err := s.conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	// A slow terminal may have blocked the echo across a policy update.
	if s.beforeCommand != nil {
		if err := s.beforeCommand(); err != nil {
			return err
		}
	}
	if s.observer != nil {
		if err := s.observer(); err != nil {
			return err
		}
	}
	_, err := io.WriteString(s.in, e.Command+"\n")
	var data []byte
	var code int
	if err == nil {
		code, data, err = operation.ReadResult(c.results)
	}
	if err != nil {
		if auditErr := s.record(Event{Kind: "exit", Command: e.Command, Status: "unknown", Code: 255}, nil); auditErr != nil {
			return auditErr
		}
		return errExecutor
	}
	if err := s.conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	// The executor uses pipes, not a PTY. Map its LF to terminal CRLF.
	if len(data) > 0 {
		if data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		if _, err := out.Write(bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))); err != nil {
			return err
		}
	}
	if err := s.record(Event{Kind: "exit", Command: e.Command, Code: code, Status: "completed"}, nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Код завершения: %d\r\n", code)
	return err
}

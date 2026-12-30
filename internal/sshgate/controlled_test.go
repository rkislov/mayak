package sshgate

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/sshgate/operation"
	"golang.org/x/crypto/ssh"
)

func operationTarget(t *testing.T, run func(ssh.Channel) error) (Target, ssh.Signer, *endpoint) {
	t.Helper()
	host, _ := testKey(t)
	user, _ := testKey(t)
	cfg := &ssh.ServerConfig{PasswordCallback: passwordCheck("viewer", "test-code"),
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if ssh.FingerprintSHA256(pub) != ssh.FingerprintSHA256(user.PublicKey()) {
				return nil, errors.New("wrong key")
			}
			return nil, nil
		}}
	cfg.AddHostKey(host)
	e := listenOne(t, func(conn net.Conn) error {
		server, channels, globals, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return err
		}
		defer server.Close()
		go ssh.DiscardRequests(globals)
		next := <-channels
		if next == nil || next.ChannelType() != "session" {
			return errors.New("expected session")
		}
		ch, reqs, err := next.Accept()
		if err != nil {
			return err
		}
		req := <-reqs
		var exec struct{ Command string }
		if req == nil || req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil || exec.Command != "mayak-ssh-exec" {
			return errors.New("expected only fixed exec")
		}
		if err := req.Reply(true, nil); err != nil {
			return err
		}
		if err := run(ch); err != nil {
			return err
		}
		ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		ch.Close()
		for req := range reqs {
			return fmt.Errorf("unexpected request %q", req.Type)
		}
		return nil
	})
	return Target{Address: e.addr, User: "viewer", Auth: "password", Secret: []byte("test-code"),
		Fingerprint: ssh.FingerprintSHA256(host.PublicKey()), Policy: &Policy{Mode: "controlled",
			Allow: []string{"id", "uname", "date"}, Deny: []string{"date"}, Alert: []string{"uname"}}}, user, e
}

func TestControlledDeniedHints(t *testing.T) {
	p := Policy{Mode: "controlled", Allow: []string{"id", "date"}, Deny: []string{"date"}}
	for raw, want := range map[string]string{
		"date -I":              "date -I",
		"whoami":               "whoami",
		"id --password=secret": "id [скрыто]",
		"sh -c hidden":         "sh [скрыто]",
		"secret-token":         "[скрыто]",
	} {
		if e := p.decide(raw, false); e.Kind != "denied" || e.Command != want {
			t.Errorf("unexpected denial hint %q", e.Command)
		}
	}
}

func TestControlledBothCredentials(t *testing.T) {
	for _, method := range []string{"password", "agent"} {
		t.Run(method, func(t *testing.T) {
			var reached []string
			dst, signer, target := operationTarget(t, func(ch ssh.Channel) error {
				if _, err := io.WriteString(ch, operation.Greeting); err != nil {
					return err
				}
				reader := bufio.NewScanner(ch)
				for reader.Scan() {
					reached = append(reached, reader.Text())
					if err := operation.WriteResult(ch, 7, []byte("answer\n")); err != nil {
						return err
					}
				}
				return reader.Err()
			})
			var events []Event
			dst.Audit = func(e Event) error { events = append(events, e); return nil }
			var s *Shell
			var err error
			if method == "agent" {
				dst.Auth = "agent"
				dst.Secret = nil
				s, err = OpenSigner(t.Context(), dst, 80, 24, signer)
			} else {
				s, err = Open(t.Context(), dst, 80, 24)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Resize(100, 50); err != nil {
				t.Fatal(err)
			}
			batch := "date\r\nuptime\nsh -c secret-value\nid --password=secret-value\r" +
				"uname \t -a\r\nid;uname\n" + strings.Repeat("x", 130) + "id\r\nid -g\b" + "u\nexit\rid\n"
			if _, err := io.WriteString(s, batch); err != nil {
				t.Fatal(err)
			}
			s.CloseWrite()
			out, err := io.ReadAll(s)
			if err != nil || !strings.Contains(string(out), "answer\r\n") || strings.Contains(string(out), "secret-value") ||
				strings.Contains(string(out), "date [") {
				t.Fatalf("output: %q %v", out, err)
			}
			if code, err := s.Wait(); err != nil || code != 0 {
				t.Fatalf("session: %d %v", code, err)
			}
			if err := target.wait(t); err != nil {
				t.Fatal(err)
			}
			if strings.Join(reached, ",") != "uname -a,id -u" {
				t.Fatalf("reached: %v", reached)
			}
			var denied, allowed, exits int
			for _, e := range events {
				if strings.Contains(e.Command+string(e.Bytes)+e.Rule, "secret-value") {
					t.Fatal("sensitive argument recorded")
				}
				switch e.Kind {
				case "command":
					allowed++
					if e.Status != "allowed" || (e.Command == "uname -a" && e.Rule != "uname") {
						t.Fatalf("allowed: %+v", e)
					}
				case "denied":
					denied++
					if e.Command == "date" && e.Rule != "deny:date" {
						t.Fatal("deny precedence")
					}
				case "exit":
					if e.Command != "" && e.Code == 7 && e.Status == "completed" {
						exits++
					}
				}
			}
			if denied != 6 || allowed != 2 || exits != 2 {
				t.Fatalf("denied=%d allowed=%d exits=%d", denied, allowed, exits)
			}
		})
	}
}

func TestControlledRequiresExecutor(t *testing.T) {
	dst, _, target := operationTarget(t, func(ch ssh.Channel) error { _, err := io.WriteString(ch, "not an executor!\n"); return err })
	if s, err := Open(t.Context(), dst, 80, 24); s != nil || !errors.Is(err, errExecutor) {
		t.Fatalf("unexpected result: %v", err)
	}
	target.wait(t)
}

func TestControlledAuditBeforeDispatch(t *testing.T) {
	dst, _, target := operationTarget(t, func(ch ssh.Channel) error {
		if _, err := io.WriteString(ch, operation.Greeting); err != nil {
			return err
		}
		b, _ := io.ReadAll(ch)
		if len(b) != 0 {
			return errors.New("operation reached target")
		}
		return nil
	})
	fail := errors.New("full")
	dst.Audit = func(e Event) error {
		if e.Kind == "command" {
			return fail
		}
		return nil
	}
	s, err := Open(t.Context(), dst, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	io.WriteString(s, "id\n")
	io.Copy(io.Discard, s)
	if _, err := s.Wait(); !errors.Is(err, fail) {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestControlledRevocationDuringEcho(t *testing.T) {
	dst, _, target := operationTarget(t, func(ch ssh.Channel) error {
		if _, err := io.WriteString(ch, operation.Greeting); err != nil {
			return err
		}
		var first [1]byte
		if n, _ := ch.Read(first[:]); n != 0 {
			return errors.New("revoked operation reached the executor")
		}
		return nil
	})
	echo, revoked := make(chan struct{}), make(chan struct{})
	dst.Audit = func(e Event) error {
		if e.Kind == "output" && string(e.Bytes) == "id\r\n" {
			close(echo)
		}
		return nil
	}
	denied := errors.New("grant changed")
	dst.BeforeCommand = func() error {
		select {
		case <-revoked:
			return denied
		default:
			return nil
		}
	}
	s, err := Open(t.Context(), dst, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Drain only the initial menu. The next write to the unbuffered
	// terminal pipe cannot finish until the client resumes reading.
	var banner [4096]byte
	if n, err := s.Read(banner[:]); err != nil || !strings.HasSuffix(string(banner[:n]), prompt) {
		t.Fatal("expected menu", err)
	}
	if _, err := io.WriteString(s, "id\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-echo:
		close(revoked)
	case <-time.After(5 * time.Second):
		t.Fatal("operation never reached the echo")
	}
	io.Copy(io.Discard, s)
	if _, err := s.Wait(); !errors.Is(err, denied) {
		t.Fatal("dispatch did not see the revoked grant", err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestControlledCatalogDispatch(t *testing.T) {
	for _, greeting := range []string{operation.LegacyGreeting, operation.Greeting} {
		t.Run(strings.TrimSpace(greeting), func(t *testing.T) {
			var reached []string
			dst, _, target := operationTarget(t, func(ch ssh.Channel) error {
				if _, err := io.WriteString(ch, greeting); err != nil {
					return err
				}
				scan := bufio.NewScanner(ch)
				for scan.Scan() {
					reached = append(reached, scan.Text())
					if err := operation.WriteResult(ch, 0, nil); err != nil {
						return err
					}
				}
				return scan.Err()
			})
			dst.Policy.Allow = []string{"id"}
			dst.Policy.Catalog = operation.Catalog{{Name: "id", Variants: operation.Variants{"-un"}}}
			want := "id -un"
			if greeting == operation.Greeting {
				dst.Policy.Allow = append(dst.Policy.Allow, "ops-health")
				dst.Policy.Catalog = append(dst.Policy.Catalog, operation.Entry{Name: "ops-health", Variants: operation.Variants{"--detail cpu"}})
				want += ",ops-health --detail cpu"
			}
			dst.Audit = func(e Event) error {
				if strings.Contains(e.Command, "unauthorized") {
					return errors.New("retained rejected argument")
				}
				return nil
			}
			s, err := Open(t.Context(), dst, 80, 24)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			dst.Policy.Catalog[0].Variants[0] = "-g"
			if _, err = io.WriteString(s, "id\nid -g\nid -un\nops-health --detail unauthorized\nops-health --detail cpu\nexit\n"); err != nil {
				t.Fatal(err)
			}
			out, err := io.ReadAll(s)
			if err != nil || !strings.Contains(string(out), "  id -un\r\n") || strings.Contains(string(out), "unauthorized") {
				t.Fatal("wrong menu or disclosure", err)
			}
			if err = target.wait(t); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(reached, ","); got != want {
				t.Fatalf("target received %q want %q", got, want)
			}
		})
	}
}

func TestControlledLegacyMissingOperation(t *testing.T) {
	dst, _, target := operationTarget(t, func(ch ssh.Channel) error {
		if _, err := io.WriteString(ch, operation.LegacyGreeting); err != nil {
			return err
		}
		if b, _ := io.ReadAll(ch); len(b) > 0 {
			return errors.New("unsupported operation dispatched")
		}
		return nil
	})
	dst.Policy.Allow = []string{"free"}
	if s, err := Open(t.Context(), dst, 80, 24); s != nil || !errors.Is(err, errExecutor) {
		t.Fatal("legacy target accepted new program", err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestControlledApprovalAfterPolicy(t *testing.T) {
	var sent, prompts []string
	dst, _, target := operationTarget(t, func(ch ssh.Channel) error {
		if _, err := io.WriteString(ch, operation.Greeting); err != nil {
			return err
		}
		input := bufio.NewScanner(ch)
		for input.Scan() {
			sent = append(sent, input.Text())
			if err := operation.WriteResult(ch, 0, nil); err != nil {
				return err
			}
		}
		return input.Err()
	})
	dst.Policy.Approval = []string{"id"}
	if dst.Policy.Validate() == nil {
		t.Fatal("approval without observer")
	}
	dst.Policy.RequireObserver = true
	dst.Policy.Approval = []string{"date"}
	if dst.Policy.Validate() == nil {
		t.Fatal("approval of prohibited operation")
	}
	dst.Policy.Approval = []string{"id"}
	dst.Audit = func(Event) error { return nil }
	dst.Observer = func() error { return nil }
	if _, err := Open(t.Context(), dst, 80, 24); err == nil {
		t.Fatal("missing approval handler accepted")
	}
	dst.Approve = func(cmd string, _ <-chan struct{}) (bool, error) {
		prompts = append(prompts, cmd)
		return len(prompts) == 2, nil
	}
	s, err := Open(t.Context(), dst, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := io.WriteString(s, "id -u root\ndate\nid -u\nid  -u\nuname -s\nexit\n"); err != nil {
		t.Fatal(err)
	}
	s.CloseWrite()
	out, err := io.ReadAll(s)
	if err != nil || !strings.Contains(string(out), "Согласование не получено") {
		t.Fatal(string(out), err)
	}
	if code, err := s.Wait(); err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
	if strings.Join(prompts, ",") != "id -u,id -u" || strings.Join(sent, ",") != "id -u,uname -s" {
		t.Fatalf("prompts %v, sent %v", prompts, sent)
	}
}

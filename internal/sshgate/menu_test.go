package sshgate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func menuClient(t *testing.T, id ssh.Signer, run func(context.Context, *Terminal) error) (*endpoint, *ssh.Client) {
	t.Helper()
	host, _ := testKey(t)
	password := func(user string, pass []byte) bool { return user == "visitor" && string(pass) == "fixture" }
	key := func(user string, pub ssh.PublicKey) bool {
		return user == "visitor" && id != nil && bytes.Equal(id.PublicKey().Marshal(), pub.Marshal())
	}
	gate := listenOne(t, func(conn net.Conn) error { return ServeMenu(t.Context(), conn, host, password, key, run) })
	var auth ssh.AuthMethod = ssh.Password("fixture")
	if id != nil {
		auth = ssh.PublicKeys(id)
	}
	client, err := ssh.Dial("tcp", gate.addr, &ssh.ClientConfig{User: "visitor", Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return gate, client
}

func forwardKeys(t *testing.T, client *ssh.Client, s *ssh.Session, keys ...[]byte) {
	t.Helper()
	ring := agent.NewKeyring()
	for _, key := range keys {
		raw, err := ssh.ParseRawPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := ring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if err := agent.ForwardToAgent(client, ring); err != nil {
		t.Fatal(err)
	}
	if err := agent.RequestAgentForwarding(s); err != nil {
		t.Fatal(err)
	}
}

func TestMenuAgentRelay(t *testing.T) {
	target := newTarget(t, "key")
	id, err := ssh.ParsePrivateKey(target.Secret)
	if err != nil {
		t.Fatal(err)
	}
	_, other := testKey(t)
	dst := target.Target
	dst.Auth, dst.Secret = "agent", nil
	gate, client := menuClient(t, id, func(ctx context.Context, term *Terminal) error {
		cols, rows := term.Size()
		if cols != 80 || rows != 24 || !term.HasAgent() {
			return errors.New("missing initial size or agent")
		}
		if _, err := io.WriteString(term, "menu"); err != nil {
			return err
		}
		var choice [1]byte
		if _, err := io.ReadFull(term, choice[:]); err != nil || choice[0] != '1' {
			return errors.New("bad choice")
		}
		signer, closer, err := term.Signer(ctx)
		if err != nil {
			return err
		}
		shell, err := OpenSigner(ctx, dst, cols, rows, signer)
		closer.Close()
		if err != nil {
			return err
		}
		return term.Relay(shell)
	})
	s := terminal(t, client)
	// The first identity offered by this agent is deliberately wrong.
	forwardKeys(t, client, s, other, target.Secret)
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	var menu [4]byte
	if _, err := io.ReadFull(out, menu[:]); err != nil || string(menu[:]) != "menu" {
		t.Fatal("menu prompt", err)
	}
	// Resize while choosing a target, then again after the relay starts.
	if ok, err := s.SendRequest("window-change", true, ssh.Marshal(struct{ Cols, Rows, W, H uint32 }{120, 41, 0, 0})); err != nil || !ok {
		t.Fatal("resize", err)
	}
	if _, err := io.WriteString(in, "1"); err != nil {
		t.Fatal(err)
	}
	target.wantSize(t, 80, 24)
	target.wantSize(t, 120, 41)
	if err := s.WindowChange(46, 132); err != nil {
		t.Fatal(err)
	}
	target.wantSize(t, 132, 46)
	testStreams(t, out, in, in.Close)
	var exit *ssh.ExitError
	if err := s.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 23 {
		t.Fatal("target status", err)
	}
	if err := gate.wait(t); err != nil {
		t.Fatal(err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestMenuPasswordPTYOnly(t *testing.T) {
	gate, client := menuClient(t, nil, func(ctx context.Context, term *Terminal) error {
		if term.HasAgent() {
			return errors.New("agent accepted for password")
		}
		if _, _, err := term.Signer(ctx); !errors.Is(err, errNoAgent) {
			return errors.New("agent opened for password")
		}
		return nil
	})
	if ok, _, err := client.SendRequest("tcpip-forward", true, nil); ok || err != nil {
		t.Fatal("forwarding", err)
	}
	for _, kind := range []string{"direct-tcpip", "auth-agent@openssh.com", "x11"} {
		if _, _, err := client.OpenChannel(kind, nil); err == nil {
			t.Fatal("accepted channel", kind)
		}
	}
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.NewSession(); err == nil {
		t.Fatal("second session accepted")
	}
	for _, kind := range []string{"shell", "exec", "subsystem", "auth-agent-req@openssh.com", "x11-req", "env"} {
		if ok, err := s.SendRequest(kind, true, nil); err != nil || ok {
			t.Fatal("invalid request", kind, err)
		}
	}
	if err := s.RequestPty("test", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.RequestAgentForwarding(s); err == nil {
		t.Fatal("password agent accepted")
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := gate.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestMenuAgentUnavailable(t *testing.T) {
	for _, mode := range []string{"not-requested", "different-key", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			id, _ := testKey(t)
			_, other := testKey(t)
			result := make(chan error, 1)
			gate, client := menuClient(t, id, func(ctx context.Context, term *Terminal) error {
				if mode == "timeout" {
					short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
					defer cancel()
					ctx = short
				}
				_, _, err := term.Signer(ctx)
				result <- err
				return nil
			})
			s := terminal(t, client)
			switch mode {
			case "different-key":
				forwardKeys(t, client, s, other)
			case "timeout":
				client.HandleChannelOpen("auth-agent@openssh.com")
				if err := agent.RequestAgentForwarding(s); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Shell(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				want := errNoAgent
				if mode == "timeout" {
					want = context.DeadlineExceeded
				}
				if !errors.Is(err, want) {
					t.Fatalf("Signer returned %v, want %v", err, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("agent access stalled")
			}
			gate.wait(t)
		})
	}
}

func TestOpenSignerRequiresHostKey(t *testing.T) {
	f := newTarget(t, "key")
	id, err := ssh.ParsePrivateKey(f.Secret)
	if err != nil {
		t.Fatal(err)
	}
	f.Auth = "agent"
	f.Fingerprint = ssh.FingerprintSHA256(id.PublicKey())
	if _, err := OpenSigner(t.Context(), f.Target, 80, 24, id); !errors.Is(err, ErrHostKey) {
		t.Fatal(err)
	}
	if f.wait(t) == nil || f.auths.Load() != 0 {
		t.Fatal("authenticated despite pin mismatch")
	}
}

func TestMenuCloseInterruptsRead(t *testing.T) {
	ready := make(chan *Terminal, 1)
	done := make(chan error, 1)
	gate, client := menuClient(t, nil, func(ctx context.Context, term *Terminal) error {
		ready <- term
		var b [1]byte
		_, err := term.Read(b[:])
		done <- err
		return err
	})
	s := terminal(t, client)
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	term := <-ready
	if err := term.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read completed without disconnect")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("terminal read survived revocation")
	}
	gate.wait(t)
}

// Simulate a key that passes the server's probe but is unavailable for signing.
type probeOnly struct{ ssh.Signer }

func (probeOnly) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("key unavailable")
}

func TestMenuKeyProbe(t *testing.T) {
	for _, method := range []string{"password", "another-key"} {
		t.Run(method, func(t *testing.T) {
			first, firstKey := testKey(t)
			second, secondKey := testKey(t)
			host, _ := testKey(t)
			gate := listenOne(t, func(c net.Conn) error {
				return ServeMenu(t.Context(), c, host,
					func(user string, pass []byte) bool { return user == "visitor" && string(pass) == "fixture" },
					func(user string, pub ssh.PublicKey) bool {
						return user == "visitor" && (bytes.Equal(pub.Marshal(), first.PublicKey().Marshal()) || bytes.Equal(pub.Marshal(), second.PublicKey().Marshal()))
					}, func(ctx context.Context, term *Terminal) error {
						if method == "password" {
							if term.HasAgent() {
								return errors.New("unsigned probe enabled agent")
							}
							return nil
						}
						signer, ch, err := term.Signer(ctx)
						if err != nil {
							return err
						}
						defer ch.Close()
						if !bytes.Equal(signer.PublicKey().Marshal(), second.PublicKey().Marshal()) {
							return errors.New("agent used probed key instead of signed key")
						}
						return nil
					})
			})
			attempt := 0
			client, err := ssh.Dial("tcp", gate.addr, &ssh.ClientConfig{
				User: "visitor", HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 3 * time.Second,
				AuthCallback: func(*ssh.ClientAuthContext) (ssh.AuthMethod, error) {
					attempt++
					switch attempt {
					case 1:
						return ssh.PublicKeys(probeOnly{first}), nil
					case 2:
						if method == "password" {
							return ssh.Password("fixture"), nil
						}
						return ssh.PublicKeys(second), nil
					default:
						return nil, errors.New("unexpected auth retry")
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			s := terminal(t, client)
			if method == "password" {
				if err := agent.RequestAgentForwarding(s); err == nil {
					t.Fatal("agent accepted after unsigned probe")
				}
			} else {
				forwardKeys(t, client, s, firstKey, secondKey)
			}
			if err := s.Shell(); err != nil {
				t.Fatal(err)
			}
			if err := s.Wait(); err != nil {
				t.Fatal(err)
			}
			if err := gate.wait(t); err != nil {
				t.Fatal(err)
			}
		})
	}
}

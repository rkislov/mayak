package sshgate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func gateway(t *testing.T, ctx context.Context, open func(int, int) (*Shell, error)) (*endpoint, ssh.Signer) {
	key, _ := testKey(t)
	return listenOne(t, func(c net.Conn) error {
		return Serve(ctx, c, key, "admission", "test-code", open)
	}), key
}

func connect(e *endpoint, key ssh.Signer, user, code string) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.Password(code)},
		HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 3 * time.Second,
	})
}

func terminal(t *testing.T, client *ssh.Client) *ssh.Session {
	t.Helper()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("test-terminal", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	return session
}

func TestServe(t *testing.T) {
	target := newTarget(t, "key")
	ctx := t.Context()
	var opens atomic.Int32
	gate, key := gateway(t, ctx, func(cols, rows int) (*Shell, error) {
		opens.Add(1)
		return Open(ctx, target.Target, cols, rows)
	})
	client, err := connect(gate, key, "admission", "test-code")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, name := range []string{"tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com", "unknown"} {
		if ok, _, err := client.SendRequest(name, true, nil); ok || err != nil {
			t.Fatalf("global %s: %v, %v", name, ok, err)
		}
	}
	for _, name := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "unknown"} {
		_, _, err := client.OpenChannel(name, nil)
		var denied *ssh.OpenChannelError
		if !errors.As(err, &denied) || denied.Reason != ssh.Prohibited {
			t.Fatalf("channel %s: %v", name, err)
		}
	}
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.NewSession(); err == nil {
		t.Fatal("second session accepted")
	}
	reject := func(name string, payload []byte) {
		t.Helper()
		if ok, err := s.SendRequest(name, true, payload); ok || err != nil {
			t.Fatalf("request %s: %v, %v", name, ok, err)
		}
	}
	reject("shell", nil)
	reject("pty-req", []byte{1})
	if err := s.RequestPty("invalid", 1001, 80, nil); err == nil {
		t.Fatal("invalid PTY accepted")
	}
	if err := s.RequestPty("client-term", 35, 101, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("duplicate", 20, 90, nil); err == nil {
		t.Fatal("second PTY accepted")
	}
	reject("shell", []byte{1})
	for _, req := range []string{"exec", "subsystem", "env", "auth-agent-req@openssh.com", "x11-req", "unknown"} {
		reject(req, ssh.Marshal(struct{ Name string }{"sftp"}))
	}
	if opens.Load() != 0 {
		t.Fatal("target opened before an authenticated PTY shell")
	}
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
	target.wantSize(t, 101, 35)
	reject("shell", nil)
	reject("exec", nil)
	reject("window-change", []byte{1})
	reject("window-change", ssh.Marshal(struct{ Cols, Rows, X, Y uint32 }{1001, 21, 0, 0}))
	if err := s.Setenv("LANG", "fixture"); err == nil {
		t.Fatal("environment accepted")
	}
	if err := s.WindowChange(70, 212); err != nil {
		t.Fatal(err)
	}
	target.wantSize(t, 212, 70)
	if err := s.WindowChange(0, 90); err != nil {
		t.Fatal(err)
	}
	target.wantSize(t, 90, 70)
	testStreams(t, out, in, in.Close)
	var exit *ssh.ExitError
	if err := s.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 23 {
		t.Fatalf("exit status lost: %v", err)
	}
	if err := gate.wait(t); err != nil || opens.Load() != 1 {
		t.Fatalf("opens=%d err=%v", opens.Load(), err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestAdmission(t *testing.T) {
	for _, tc := range [][2]string{{"other", "test-code"}, {"admission", "wrong"}} {
		var opens atomic.Int32
		gate, key := gateway(t, t.Context(), func(int, int) (*Shell, error) {
			opens.Add(1)
			return nil, errors.New("unexpected open")
		})
		if client, err := connect(gate, key, tc[0], tc[1]); err == nil {
			client.Close()
			t.Fatal("invalid credentials accepted")
		}
		if gate.wait(t) == nil || opens.Load() != 0 {
			t.Fatal("unexpected target access")
		}
	}
	revoked := errors.New("admission revoked")
	gate, key := gateway(t, t.Context(), func(int, int) (*Shell, error) {
		return nil, revoked
	})
	client, err := connect(gate, key, "admission", "test-code")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := terminal(t, client).Shell(); err == nil || !errors.Is(gate.wait(t), revoked) {
		t.Fatal("shell admitted after access revocation")
	}
}

func TestCancelActiveProxy(t *testing.T) {
	target := newTarget(t, "password")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate, key := gateway(t, ctx, func(cols, rows int) (*Shell, error) {
		return Open(ctx, target.Target, cols, rows)
	})
	client, err := connect(gate, key, "admission", "test-code")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s := terminal(t, client)
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	target.wantSize(t, 80, 24)
	cancel()
	gate.wait(t)
	target.wait(t)
	if _, err := client.NewSession(); err == nil {
		t.Fatal("connection survived cancellation")
	}
}

func TestCancelHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate, _ := gateway(t, ctx, func(int, int) (*Shell, error) {
		return nil, errors.New("unexpected open")
	})
	c, err := net.DialTimeout("tcp", gate.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var version [4]byte
	if _, err := io.ReadFull(c, version[:]); err != nil || string(version[:]) != "SSH-" {
		t.Fatal("missing SSH identification")
	}
	cancel()
	if gate.wait(t) == nil {
		t.Fatal("cancelled SSH handshake succeeded")
	}
}

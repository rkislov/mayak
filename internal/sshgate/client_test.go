package sshgate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

type endpoint struct {
	addr string
	done chan struct{}
	err  error
}

func (e *endpoint) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-e.done:
		return e.err
	case <-time.After(5 * time.Second):
		t.Fatal("SSH fixture did not stop")
		return nil
	}
}

// Each fixture owns one ephemeral loopback socket. An independent deadline
// also bounds tests for broken EOF handling or a stalled handshake.
func listenOne(t *testing.T, run func(net.Conn) error) *endpoint {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &endpoint{addr: l.Addr().String(), done: make(chan struct{})}
	ctx := t.Context()
	go func() {
		defer close(e.done)
		c, err := l.Accept()
		if err != nil {
			e.err = err
			return
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		e.err = run(c)
	}()
	t.Cleanup(func() {
		l.Close()
		e.wait(t)
	})
	return e
}

type targetFixture struct {
	Target
	*endpoint
	auths atomic.Int32
	sizes chan [2]int
}

func newTarget(t *testing.T, method string) *targetFixture {
	t.Helper()
	host, _ := testKey(t)
	identity, private := testKey(t)
	f := &targetFixture{sizes: make(chan [2]int, 4)}
	f.User, f.Auth, f.Fingerprint = "operator", method, ssh.FingerprintSHA256(host.PublicKey())
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(host)
	switch method {
	case "password":
		f.Secret = []byte("fixture password with spaces ")
		cfg.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			f.auths.Add(1)
			if meta.User() != "operator" || string(password) != "fixture password with spaces " {
				return nil, errors.New("bad credentials")
			}
			return nil, nil
		}
	case "key":
		f.Secret = private
		cfg.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			f.auths.Add(1)
			if meta.User() != "operator" || !bytes.Equal(key.Marshal(), identity.PublicKey().Marshal()) {
				return nil, errors.New("bad public key")
			}
			return nil, nil
		}
	}
	f.endpoint = listenOne(t, func(c net.Conn) error {
		server, channels, globals, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return err
		}
		defer server.Close()
		go ssh.DiscardRequests(globals)
		next, ok := <-channels
		if !ok || next.ChannelType() != "session" {
			return errors.New("expected session channel")
		}
		ch, requests, err := next.Accept()
		if err != nil {
			return err
		}
		if err := f.serveTerminal(ch, requests); err != nil {
			return err
		}
		if err := ch.Close(); err != nil {
			return err
		}
		// Wait for SSH_MSG_CHANNEL_CLOSE before tearing down TCP.
		for range requests {
		}
		return nil
	})
	f.Address = f.addr
	return f
}

// Echo all input after EOF, then return a nonzero exit status. Reject any
// attempt to pass through client-controlled environment or extra requests.
func (f *targetFixture) serveTerminal(ch ssh.Channel, requests <-chan *ssh.Request) error {
	var pty struct {
		Term                      string
		Cols, Rows, Width, Height uint32
		Modes                     string
	}
	req := <-requests
	if req == nil || req.Type != "pty-req" || ssh.Unmarshal(req.Payload, &pty) != nil ||
		pty.Term != "xterm-256color" || pty.Modes != "\x00" {
		return errors.New("invalid PTY request")
	}
	f.sizes <- [2]int{int(pty.Cols), int(pty.Rows)}
	if err := req.Reply(true, nil); err != nil {
		return err
	}
	req = <-requests
	if req == nil || req.Type != "shell" || len(req.Payload) != 0 {
		return errors.New("expected shell")
	}
	if err := req.Reply(true, nil); err != nil {
		return err
	}
	if _, err := ch.Stderr().Write([]byte("!")); err != nil {
		return err
	}
	input := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(ch)
		input <- data
	}()
	for {
		select {
		case req, ok := <-requests:
			if !ok {
				return io.EOF
			}
			var size struct{ Cols, Rows, X, Y uint32 }
			if req.Type != "window-change" || ssh.Unmarshal(req.Payload, &size) != nil {
				return fmt.Errorf("unexpected forwarded request %q", req.Type)
			}
			f.sizes <- [2]int{int(size.Cols), int(size.Rows)}
		case data := <-input:
			if _, err := ch.Write(data); err != nil {
				return err
			}
			_, err := ch.SendRequest("exit-status", false, []byte{0, 0, 0, 23})
			return err
		}
	}
}

func testStreams(t *testing.T, out io.Reader, in io.Writer, closeWrite func() error) {
	t.Helper()
	var greeting [1]byte
	if _, err := io.ReadFull(out, greeting[:]); err != nil || greeting[0] != '!' {
		t.Fatalf("stderr greeting %q: %v", greeting, err)
	}
	// Larger than an SSH channel window. An early Close loses the tail.
	want := bytes.Repeat([]byte("terminal\x00\r\n"), 200000)
	if _, err := in.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := closeWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(out)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: %d / %d bytes, %v", len(got), len(want), err)
	}
}

func (f *targetFixture) wantSize(t *testing.T, cols, rows int) {
	t.Helper()
	select {
	case got := <-f.sizes:
		if got != [2]int{cols, rows} {
			t.Fatalf("got terminal size %v, want %d×%d", got, cols, rows)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing terminal dimensions")
	}
}

func TestOpen(t *testing.T) {
	for _, method := range []string{"password", "key"} {
		t.Run(method, func(t *testing.T) {
			f := newTarget(t, method)
			shell, err := Open(t.Context(), f.Target, 123, 45)
			if err != nil {
				t.Fatal(err)
			}
			defer shell.Close()
			f.wantSize(t, 123, 45)
			if err := shell.Resize(0, 40); err == nil {
				t.Fatal("invalid resize accepted")
			}
			if err := shell.Resize(201, 60); err != nil {
				t.Fatal(err)
			}
			f.wantSize(t, 201, 60)
			testStreams(t, shell, shell, shell.CloseWrite)
			if status, err := shell.Wait(); status != 23 || err != nil {
				t.Fatalf("Wait = %d, %v", status, err)
			}
			if err := f.wait(t); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHostPinBeforeAuthentication(t *testing.T) {
	f := newTarget(t, "password")
	other, _ := testKey(t)
	f.Fingerprint = ssh.FingerprintSHA256(other.PublicKey())
	if _, err := Open(t.Context(), f.Target, 80, 24); !errors.Is(err, ErrHostKey) {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.wait(t) == nil || f.auths.Load() != 0 {
		t.Fatal("credentials sent to a different host")
	}
}

func TestValidateBeforeDial(t *testing.T) {
	for _, pair := range [][2]int{{0, 20}, {80, -1}, {1001, 25}, {100, 1001}} {
		if _, err := Open(t.Context(), Target{}, pair[0], pair[1]); !errors.Is(err, errSize) {
			t.Fatalf("invalid size %v: %v", pair, err)
		}
	}
	if !ValidSize(1, 1) || !ValidSize(1000, 1000) {
		t.Fatal("valid size rejected")
	}
	host, _ := testKey(t)
	valid := Target{Address: "127.0.0.1:22", User: "operator", Auth: "password",
		Fingerprint: ssh.FingerprintSHA256(host.PublicKey()), Secret: []byte("fixture")}
	for _, change := range []func(*Target){
		func(t *Target) { t.Fingerprint = "" },
		func(t *Target) { t.Fingerprint = "MD5:abc" },
		func(t *Target) { t.Secret = nil },
		func(t *Target) { t.Auth = "key" },
		func(t *Target) { t.Auth = "agent" },
	} {
		bad := valid
		change(&bad)
		if _, err := clientConfig(bad); err == nil {
			t.Fatal("invalid target accepted")
		}
	}
}

func TestCancelWithUnreadOutput(t *testing.T) {
	f := newTarget(t, "password")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	shell, err := Open(ctx, f.Target, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer shell.Close()
	cancel()
	select {
	case <-shell.done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not unblock output")
	}
	if status, err := shell.Wait(); status != 255 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %d, %v", status, err)
	}
	f.wait(t)
}

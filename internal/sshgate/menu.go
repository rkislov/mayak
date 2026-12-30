package sshgate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Terminal is the single interactive PTY of an authenticated menu client.
// The menu owns stdin and stdout until it transfers them to Relay.
type Terminal struct {
	ctx      context.Context
	server   *ssh.ServerConn
	ch       ssh.Channel
	agentKey ssh.PublicKey

	mu         sync.Mutex
	cols, rows int
	shell      *Shell
}

func (t *Terminal) Read(p []byte) (int, error)  { return t.ch.Read(p) }
func (t *Terminal) Write(p []byte) (int, error) { return t.ch.Write(p) }

// Close aborts the whole menu transport, including a pending Read or agent
// request. Use it when access has been revoked.
func (t *Terminal) Close() error { return t.server.Close() }

func (t *Terminal) Size() (int, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cols, t.rows
}

// HasAgent requires both a verified key login and an explicit forwarding
// request. The key must still be present when Signer opens the agent.
func (t *Terminal) HasAgent() bool { return t.agentKey != nil }

func (t *Terminal) resize(req *ssh.Request) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w, h, ok := terminalSize(req, t.cols, t.rows)
	if !ok {
		return false, nil
	}
	t.cols, t.rows = w, h
	if t.shell != nil {
		return true, t.shell.Resize(w, h)
	}
	return true, nil
}

// Relay consumes shell and ends the menu with the target's exit status.
// Apply any resize received during target setup before copying input.
func (t *Terminal) Relay(shell *Shell) error {
	if shell == nil {
		return errors.New("ssh: target unavailable")
	}
	defer shell.Close()
	t.mu.Lock()
	if t.shell != nil {
		t.mu.Unlock()
		return errors.New("ssh: terminal already in use")
	}
	if t.cols != shell.initialCols || t.rows != shell.initialRows {
		if err := shell.Resize(t.cols, t.rows); err != nil {
			t.mu.Unlock()
			return err
		}
	}
	t.shell = shell
	t.mu.Unlock()
	select {
	case err := <-relay(t.ch, shell):
		return err
	case <-t.ctx.Done():
		return t.ctx.Err()
	}
}

// ServeMenu owns conn. Serve's ephemeral password admissions never opt into
// the agent channel supported here. Authentication callbacks must only grant
// access, as a public key probe alone is not proof of possession.
func ServeMenu(ctx context.Context, conn net.Conn, key ssh.Signer,
	password func(user string, pass []byte) bool,
	publicKey func(user string, pub ssh.PublicKey) bool,
	run func(context.Context, *Terminal) error) error {
	defer conn.Close()
	if key == nil || (password == nil && publicKey == nil) || run == nil {
		return errors.New("ssh: incomplete menu configuration")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 6}
	cfg.AddHostKey(key)
	denied := errors.New("ssh: access denied")
	if password != nil {
		cfg.PasswordCallback = func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if !password(meta.User(), pass) {
				return nil, denied
			}
			return nil, nil
		}
	}
	var verified ssh.PublicKey
	if publicKey != nil {
		cfg.PublicKeyCallback = func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if !publicKey(meta.User(), pub) {
				return nil, denied
			}
			return nil, nil
		}
		cfg.VerifiedPublicKeyCallback = func(meta ssh.ConnMetadata, pub ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			// Bind the final identity to the signed key, even after a
			// different public-key probe or a concurrent key revocation.
			if !publicKey(meta.User(), pub) {
				return nil, denied
			}
			verified = pub
			return perms, nil
		}
	}
	server, channels, globals, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return errors.Join(ErrHandshake, err)
	}
	defer server.Close()
	go ssh.DiscardRequests(globals)

	term := &Terminal{ctx: ctx, server: server}
	var requests <-chan *ssh.Request
	var finished chan error
	defer func() {
		if finished != nil {
			cancel()
			conn.Close()
			<-finished
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case next, ok := <-channels:
			if !ok {
				return io.EOF
			}
			if term.ch != nil || next.ChannelType() != "session" || len(next.ExtraData()) != 0 {
				if err := next.Reject(ssh.Prohibited, "only one terminal session is allowed"); err != nil {
					return err
				}
				continue
			}
			term.ch, requests, err = next.Accept()
			if err != nil {
				return err
			}
		case req, ok := <-requests:
			if !ok {
				return io.EOF
			}
			accept := false
			switch req.Type {
			case "pty-req", "window-change":
				accept, err = term.resize(req)
				if err != nil {
					return err
				}
			case "auth-agent-req@openssh.com":
				if finished == nil && verified != nil && term.agentKey == nil && len(req.Payload) == 0 {
					term.agentKey = verified
					accept = true
				}
			case "shell":
				cols, _ := term.Size()
				if finished == nil && cols > 0 && len(req.Payload) == 0 {
					if err := conn.SetDeadline(time.Time{}); err != nil {
						return err
					}
					accept = true
				}
			}
			if err := req.Reply(accept, nil); err != nil {
				return err
			}
			if accept && req.Type == "shell" {
				finished = make(chan error, 1)
				go func() { finished <- run(ctx, term) }()
			}
		case result := <-finished:
			finished = nil
			// relay already sent the destination's exit status.
			if term.shell == nil {
				var status uint32
				if result != nil {
					status = 1
				}
				_, err := term.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				result = errors.Join(result, err)
			}
			return errors.Join(result, finishChannel(ctx, conn, term.ch, requests))
		}
	}
}

var errNoAgent = errors.New("ssh: authenticated key unavailable from agent")

// An ssh.Channel has no deadline. If the peer stalls channel opening, key
// enumeration or signing, closing the transport also unblocks pending reads.
func (t *Terminal) agentCall(ctx context.Context, call func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { t.server.Close() })
	defer stop()
	err := call()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type menuSigner struct {
	terminal *Terminal
	ctx      context.Context
	signer   ssh.AlgorithmSigner
}

// Do not return an ssh.Channel behind io.Closer. Callers should have no
// access to unrelated identities or other operations on the client agent.
type agentCloser struct{ io.Closer }

func (s *menuSigner) PublicKey() ssh.PublicKey { return s.signer.PublicKey() }
func (s *menuSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, "")
}
func (s *menuSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var sig *ssh.Signature
	err := s.terminal.agentCall(s.ctx, func() error {
		var err error
		sig, err = s.signer.SignWithAlgorithm(r, data, algorithm)
		return err
	})
	return sig, err
}

// Signer opens an agent channel back to the menu client, returning only the
// signer whose public key authenticated this connection. Close the channel as
// soon as OpenSigner returns. No socket or private key is exported.
func (t *Terminal) Signer(ctx context.Context) (ssh.Signer, io.Closer, error) {
	if !t.HasAgent() {
		return nil, nil, errNoAgent
	}
	var ch ssh.Channel
	var signer ssh.AlgorithmSigner
	err := t.agentCall(ctx, func() error {
		var requests <-chan *ssh.Request
		var err error
		ch, requests, err = t.server.OpenChannel("auth-agent@openssh.com", nil)
		if err != nil {
			return errNoAgent
		}
		go ssh.DiscardRequests(requests)
		keys, err := agent.NewClient(ch).Signers()
		if err != nil {
			return errNoAgent
		}
		want := t.agentKey.Marshal()
		for _, k := range keys {
			if bytes.Equal(want, k.PublicKey().Marshal()) {
				if candidate, ok := k.(ssh.AlgorithmSigner); ok {
					signer = candidate
					return nil
				}
			}
		}
		return errNoAgent
	})
	if err != nil {
		if ch != nil {
			ch.Close()
		}
		return nil, nil, err
	}
	return &menuSigner{terminal: t, ctx: ctx, signer: signer}, agentCloser{ch}, nil
}

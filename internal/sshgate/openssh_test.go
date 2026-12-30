//go:build darwin || linux

package sshgate

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Exercise the installed OpenSSH client with no user configuration, real
// credentials or agent. Both the gateway and the target run in this process.
func TestOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH client not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	target := newTarget(t, "password")
	gate, key := gateway(t, ctx, func(cols, rows int) (*Shell, error) {
		return Open(ctx, target.Target, cols, rows)
	})
	dir := t.TempDir()
	known := filepath.Join(dir, "known_hosts")
	ask := filepath.Join(dir, "askpass")
	if err := os.WriteFile(known, append([]byte("fixture "), ssh.MarshalAuthorizedKey(key.PublicKey())...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ask, []byte("#!/bin/sh\necho test-code\n"), 0700); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(gate.addr)
	cmd := exec.CommandContext(ctx, bin, "-F", "/dev/null", "-tt", "-p", port,
		"-oHostKeyAlias=fixture", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile="+known,
		"-oGlobalKnownHostsFile=/dev/null", "-oIdentityFile=none", "-oIdentityAgent=none",
		"-oPreferredAuthentications=password", "-oNumberOfPasswordPrompts=1", "admission@"+host)
	cmd.Env = []string{"HOME=" + dir, "SSH_ASKPASS=" + ask, "SSH_ASKPASS_REQUIRE=force", "TERM=xterm"}
	cmd.Stdin = strings.NewReader("ping\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 || string(out) != "!ping\n" {
		t.Fatalf("ssh: %v, stdout=%q, stderr=%q", err, out, stderr.String())
	}
	target.wantSize(t, 80, 24)
	if err := gate.wait(t); err != nil {
		t.Fatal(err)
	}
}

// Exercise OpenSSH's ordering of auth-agent, pty and shell requests with
// an isolated in-memory test identity. No personal agent or key is accessed.
func TestOpenSSHMenu(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH client not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	target := newTarget(t, "key")
	dst := target.Target
	dst.Auth, dst.Secret = "agent", nil
	raw, err := ssh.ParseRawPrivateKey(target.Secret)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
		t.Fatal(err)
	}
	// macOS imposes a short sockaddr_un path limit.
	dir, err := os.MkdirTemp("/tmp", "mayak-agent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				agent.ServeAgent(ring, c)
			}()
		}
	}()
	key, _ := testKey(t)
	gate := listenOne(t, func(c net.Conn) error {
		return ServeMenu(ctx, c, key, nil, func(user string, pub ssh.PublicKey) bool {
			return user == "visitor" && bytes.Equal(pub.Marshal(), id.PublicKey().Marshal())
		}, func(ctx context.Context, term *Terminal) error {
			signer, closer, err := term.Signer(ctx)
			if err != nil {
				return err
			}
			cols, rows := term.Size()
			shell, err := OpenSigner(ctx, dst, cols, rows, signer)
			closer.Close()
			if err != nil {
				return err
			}
			return term.Relay(shell)
		})
	})
	known := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(known, append([]byte("fixture "), ssh.MarshalAuthorizedKey(key.PublicKey())...), 0600); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(gate.addr)
	cmd := exec.CommandContext(ctx, bin, "-F", "/dev/null", "-A", "-tt", "-p", port,
		"-oHostKeyAlias=fixture", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile="+known,
		"-oGlobalKnownHostsFile=/dev/null", "-oIdentityFile=none", "-oBatchMode=yes",
		"-oPreferredAuthentications=publickey", "visitor@"+host)
	cmd.Env = []string{"HOME=" + dir, "SSH_AUTH_SOCK=" + socket, "TERM=xterm"}
	cmd.Stdin = strings.NewReader("ping\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 || string(out) != "!ping\n" {
		t.Fatalf("ssh: %v, stdout=%q, stderr=%q, gate=%v", err, out, stderr.String(), gate.wait(t))
	}
	if err := gate.wait(t); err != nil {
		t.Fatal(err)
	}
	if err := target.wait(t); err != nil {
		t.Fatal(err)
	}
}

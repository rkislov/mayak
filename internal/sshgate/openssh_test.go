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

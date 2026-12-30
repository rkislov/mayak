// Package sshgate connects authorized terminals to pinned SSH hosts.
package sshgate

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const MaxDimension = 1000

func ValidSize(cols, rows int) bool {
	return cols > 0 && cols <= MaxDimension && rows > 0 && rows <= MaxDimension
}

var (
	errSize    = errors.New("ssh: invalid terminal size")
	ErrHostKey = errors.New("ssh: invalid or mismatched host key fingerprint")
)

// Target is selected by the caller from the managed inventory. Secret contains
// the exact password bytes or an unencrypted private key for Auth "key".
type Target struct {
	Address, User, Auth, Fingerprint string
	Secret                           []byte
	Policy                           *Policy
	Audit                            func(Event) error
	// BeforeCommand revalidates the session after the terminal echo and
	// immediately before dispatching each operation to the remote executor.
	BeforeCommand func() error
	// Observer validates the live reviewer before setup, input and output.
	Observer func() error
	Approve  func(string, <-chan struct{}) (bool, error)
}

// ValidFingerprint accepts canonical unpadded ssh.FingerprintSHA256 values.
func ValidFingerprint(pin string) bool {
	raw, ok := strings.CutPrefix(pin, "SHA256:")
	if !ok || len(raw) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	// Even a strict base64 decoder skips CR and LF.
	digest, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return err == nil && len(digest) == sha256.Size
}

func clientConfig(t Target) (*ssh.ClientConfig, error) {
	if len(t.Secret) == 0 {
		return nil, errors.New("ssh: incomplete target")
	}
	var auth ssh.AuthMethod
	switch t.Auth {
	case "password":
		auth = ssh.Password(string(t.Secret))
	case "key":
		signer, err := ssh.ParsePrivateKey(t.Secret)
		if err != nil {
			return nil, errors.New("ssh: expected an unencrypted private key")
		}
		auth = ssh.PublicKeys(signer)
	default:
		return nil, errors.New("ssh: unsupported authentication method")
	}
	return pinnedConfig(t, auth)
}

func pinnedConfig(t Target, auth ssh.AuthMethod) (*ssh.ClientConfig, error) {
	pin := t.Fingerprint
	if !ValidFingerprint(pin) {
		return nil, ErrHostKey
	}
	if t.Address == "" || t.User == "" {
		return nil, errors.New("ssh: incomplete target")
	}
	return &ssh.ClientConfig{
		User: t.User,
		Auth: []ssh.AuthMethod{auth},
		// Prefer the Ed25519 host key documented for multi-key OpenSSH servers.
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != pin {
				return ErrHostKey
			}
			return nil
		},
	}, nil
}

// Shell combines the target's stdout and stderr into a single terminal stream.
type Shell struct {
	initialCols, initialRows int
	conn                     net.Conn
	session                  *ssh.Session
	in                       io.WriteCloser
	out                      *io.PipeReader
	inputMu                  sync.Mutex
	outputMu                 sync.Mutex
	auditMu                  sync.Mutex
	audit                    func(Event) error
	beforeCommand            func() error
	observer                 func() error
	approve                  func(string, <-chan struct{}) (bool, error)
	auditErr                 error
	auditDone                bool
	echo                     echoTracker
	policy                   Policy
	control                  *controller
	closeOnce                sync.Once
	closed                   chan struct{}
	done                     chan struct{}
	status                   int
	err                      error
}

// Open bounds setup (including PTY and shell requests) to 15 seconds. The
// caller's context controls the whole lifetime of the resulting session.
func Open(ctx context.Context, t Target, cols, rows int) (*Shell, error) {
	if !ValidSize(cols, rows) {
		return nil, errSize
	}
	cfg, err := clientConfig(t)
	if err != nil {
		return nil, err
	}
	return openConfigured(ctx, t, cols, rows, cfg)
}

// OpenSigner authenticates with just the selected signer. No stored target
// credentials or agent forwarding requests are sent to the destination.
func OpenSigner(ctx context.Context, t Target, cols, rows int, signer ssh.Signer) (*Shell, error) {
	if !ValidSize(cols, rows) {
		return nil, errSize
	}
	if signer == nil || (t.Auth != "" && t.Auth != "agent") {
		return nil, errors.New("ssh: expected agent authentication")
	}
	cfg, err := pinnedConfig(t, ssh.PublicKeys(signer))
	if err != nil {
		return nil, err
	}
	return openConfigured(ctx, t, cols, rows, cfg)
}

func openConfigured(ctx context.Context, t Target, cols, rows int, cfg *ssh.ClientConfig) (*Shell, error) {
	var policy Policy
	if t.Policy != nil {
		if err := t.Policy.Validate(); err != nil {
			return nil, err
		}
		policy = Policy{ChatApproval: t.Policy.ChatApproval, RequireObserver: t.Policy.RequireObserver, Approval: slices.Clone(t.Policy.Approval), Mode: t.Policy.Mode, Catalog: t.Policy.Catalog.Clone(), Allow: slices.Clone(t.Policy.Allow),
			Deny: slices.Clone(t.Policy.Deny), Alert: slices.Clone(t.Policy.Alert)}
	}
	if policy.NeedsReview() {
		if t.Observer == nil || t.Audit == nil || len(policy.Approval) > 0 && t.Approve == nil {
			return nil, errors.New("ssh: missing observer")
		}
		if err := t.Observer(); err != nil {
			return nil, err
		}
	}
	addr := t.Address
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(setup, "tcp", addr)
	if err != nil {
		return nil, err
	}
	r, w := io.Pipe()
	s := &Shell{conn: conn, out: r, done: make(chan struct{}), initialCols: cols, initialRows: rows,
		closed: make(chan struct{}), policy: policy, audit: t.Audit, observer: t.Observer, approve: t.Approve, beforeCommand: t.BeforeCommand}
	output := &terminalOutput{shell: s, dest: w}
	stop := context.AfterFunc(ctx, func() { s.Close() })
	started := false
	defer func() {
		if !started {
			stop()
			s.Close()
		}
	}()
	deadline, _ := setup.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	c, channels, requests, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return nil, err
	}
	client := ssh.NewClient(c, channels, requests)
	s.session, err = client.NewSession()
	if err != nil {
		return nil, err
	}
	s.in, err = s.session.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := s.record(Event{Kind: "resize", Cols: cols, Rows: rows}, nil); err != nil {
		return nil, err
	}
	run := s.session.Wait
	if policy.Mode == "controlled" {
		if err := s.startExecutor(); err != nil {
			return nil, err
		}
		run = func() error { return s.control.serve(s, output) }
	} else {
		s.session.Stdout, s.session.Stderr = output, output
		if err := s.session.RequestPty("xterm-256color", rows, cols, nil); err != nil {
			return nil, err
		}
		if err := s.session.Shell(); err != nil {
			return nil, err
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	started = true
	go func() {
		// Session.Wait drains both output copies before returning. Closing
		// the pipe here lets callers read the last bytes before calling Wait.
		err := run()
		var exit *ssh.ExitError
		switch {
		case ctx.Err() != nil:
			s.status, s.err = 255, ctx.Err()
		case errors.As(err, &exit):
			s.status = exit.ExitStatus()
		case err != nil:
			s.status, s.err = 255, err
		}
		status := "completed"
		if s.err != nil {
			status = "unknown"
		}
		if auditErr := s.record(Event{Kind: "exit", Status: status, Code: s.status}, nil); auditErr != nil {
			s.status, s.err = 255, auditErr
		}
		stop()
		conn.Close()
		w.Close()
		close(s.done)
	}()
	return s, nil
}

func (s *Shell) Read(p []byte) (int, error) {
	n, err := s.out.Read(p)
	if n > 0 && s.observer != nil {
		if check := s.observer(); check != nil {
			return 0, check
		}
	}
	return n, err
}

func (s *Shell) Write(p []byte) (int, error) {
	s.inputMu.Lock()
	defer s.inputMu.Unlock()
	if err := s.record(Event{Kind: "input", Code: len(p)}, p); err != nil {
		return 0, err
	}
	if s.observer != nil {
		if err := s.observer(); err != nil {
			return 0, err
		}
	}
	if s.control != nil {
		return s.control.write(s, p)
	}
	return s.in.Write(p)
}

// CloseWrite sends EOF to the target while keeping its output readable.
func (s *Shell) CloseWrite() error {
	s.inputMu.Lock()
	defer s.inputMu.Unlock()
	if s.control != nil {
		if !s.control.eof {
			s.control.eof = true
			close(s.control.input)
		}
		return nil
	}
	return s.in.Close()
}

func (s *Shell) Resize(cols, rows int) error {
	if !ValidSize(cols, rows) {
		return errSize
	}
	if err := s.record(Event{Kind: "resize", Cols: cols, Rows: rows}, nil); err != nil {
		return err
	}
	if s.control != nil {
		return nil
	}
	if s.observer != nil {
		if err := s.observer(); err != nil {
			return err
		}
	}
	return s.session.WindowChange(rows, cols)
}

// Close interrupts blocked reads and writes, including an unread output pipe.
func (s *Shell) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.out.Close()
		s.conn.Close()
	})
	return nil
}

// Wait returns the remote exit status, including nonzero codes. Drain output
// before or concurrently with Wait. Transport errors return status 255.
func (s *Shell) Wait() (int, error) {
	<-s.done
	return s.status, s.err
}

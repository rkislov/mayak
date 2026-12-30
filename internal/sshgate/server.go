package sshgate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// Only an unauthenticated connection may be retried on an admission port.
var ErrHandshake = errors.New("ssh: handshake failed")

func passwordCheck(username, code string) func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
	wantUser, wantCode := sha256.Sum256([]byte(username)), sha256.Sum256([]byte(code))
	return func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		user, pass := sha256.Sum256([]byte(meta.User())), sha256.Sum256(password)
		match := subtle.ConstantTimeCompare(wantUser[:], user[:]) &
			subtle.ConstantTimeCompare(wantCode[:], pass[:])
		if match != 1 {
			return nil, errors.New("ssh: access denied")
		}
		return nil, nil
	}
}

// RFC 4254 §6.2: ignore zero dimensions. OpenSSH -tt without a local TTY
// can send two zeros, so start with 80×24 and retain the current size later.
func dimensions(cols, rows uint32, currentCols, currentRows int) (int, int, bool) {
	if cols != 0 {
		currentCols = int(cols)
	}
	if rows != 0 {
		currentRows = int(rows)
	}
	return currentCols, currentRows, ValidSize(currentCols, currentRows)
}

// terminalSize accepts one initial PTY and subsequent RFC 4254 resizes.
// Terminal modes, environment and the requested terminal type stay local.
func terminalSize(req *ssh.Request, cols, rows int) (int, int, bool) {
	switch req.Type {
	case "pty-req":
		var pty struct {
			Term                      string
			Cols, Rows, Width, Height uint32
			Modes                     string
		}
		if cols == 0 && ssh.Unmarshal(req.Payload, &pty) == nil {
			return dimensions(pty.Cols, pty.Rows, 80, 24)
		}
	case "window-change":
		var size struct{ Cols, Rows, Width, Height uint32 }
		if cols != 0 && ssh.Unmarshal(req.Payload, &size) == nil {
			return dimensions(size.Cols, size.Rows, cols, rows)
		}
	}
	return cols, rows, false
}

// Serve takes ownership of conn. Only a single authenticated PTY shell can
// reach open, where the caller revalidates access and consumes the admission.
func Serve(ctx context.Context, conn net.Conn, key ssh.Signer, username, code string,
	open func(cols, rows int) (*Shell, error)) error {
	if open == nil {
		conn.Close()
		return errors.New("ssh: incomplete admission")
	}
	return ServeContext(ctx, conn, key, username, code, func(_ context.Context, w, h int) (*Shell, error) { return open(w, h) })
}

// ServeContext cancels a pending connection when the authenticated SSH
// client disconnects, including during a wait for a live reviewer.
func ServeContext(ctx context.Context, conn net.Conn, key ssh.Signer, username, code string,
	open func(context.Context, int, int) (*Shell, error)) error {
	defer conn.Close()
	if key == nil || username == "" || code == "" || open == nil {
		return errors.New("ssh: incomplete admission")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 1, PasswordCallback: passwordCheck(username, code)}
	cfg.BannerCallback = func(ssh.ConnMetadata) string {
		return "Маяк · Команды и вывод SSH могут записываться. Возможен просмотр администратором.\r\n"
	}
	cfg.AddHostKey(key)
	server, channels, globals, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return errors.Join(ErrHandshake, err)
	}
	defer server.Close()
	clientCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	go func() { _ = server.Wait(); disconnect() }()
	go ssh.DiscardRequests(globals) // Deny all global requests, including tcpip-forward.

	var ch ssh.Channel
	var requests <-chan *ssh.Request
	var shell *Shell
	var finished <-chan error
	var cols, rows int
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case next, ok := <-channels:
			if !ok {
				return io.EOF
			}
			if ch != nil || next.ChannelType() != "session" || len(next.ExtraData()) != 0 {
				if err := next.Reject(ssh.Prohibited, "only one terminal session is allowed"); err != nil {
					return err
				}
				continue
			}
			ch, requests, err = next.Accept()
			if err != nil {
				return err
			}
		case req, ok := <-requests:
			if !ok {
				return io.EOF
			}
			// RFC 4254 sections 6.2, 6.5 and 6.7. Never relay environment,
			// terminal modes, exec, subsystems, X11 or agent forwarding.
			accept := false
			switch req.Type {
			case "pty-req", "window-change":
				if w, h, ok := terminalSize(req, cols, rows); ok {
					cols, rows = w, h
					if shell != nil {
						if err := shell.Resize(cols, rows); err != nil {
							return err
						}
					}
					accept = true
				}
			case "shell":
				if cols != 0 && shell == nil && len(req.Payload) == 0 {
					if err := ctx.Err(); err != nil {
						return err
					}
					if err := conn.SetDeadline(time.Time{}); err != nil {
						return err
					}
					shell, err = open(clientCtx, cols, rows)
					if shell == nil && err == nil {
						err = errors.New("ssh: target unavailable")
					}
					if err != nil {
						req.Reply(false, nil)
						return err
					}
					defer shell.Close()
					accept = true
				}
			}
			if err := req.Reply(accept, nil); err != nil {
				return err
			}
			if shell != nil && finished == nil {
				finished = relay(ch, shell)
			}
		case result := <-finished:
			return errors.Join(result, finishChannel(ctx, conn, ch, requests))
		}
	}
}

// Wait for SSH_MSG_CHANNEL_CLOSE before dropping TCP. Otherwise window
// adjustments still in flight can cause a reset and truncate terminal output.
func finishChannel(ctx context.Context, conn net.Conn, ch ssh.Channel, requests <-chan *ssh.Request) error {
	deadline := time.Now().Add(3 * time.Second)
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := ch.Close(); err != nil {
		return err
	}
	timeout := time.After(time.Until(deadline))
	for {
		select {
		case _, ok := <-requests:
			if !ok {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return context.DeadlineExceeded
		}
	}
}

func relay(ch ssh.Channel, shell *Shell) <-chan error {
	done := make(chan error, 1)
	go func() {
		// Local EOF ends input only. The remote terminal may still have
		// buffered output and an exit status to deliver.
		io.Copy(shell, ch)
		shell.CloseWrite()
	}()
	go func() {
		if _, err := io.Copy(ch, shell); err != nil {
			done <- err
			return
		}
		status, err := shell.Wait()
		_, sendErr := ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		done <- errors.Join(err, sendErr)
	}()
	return done
}

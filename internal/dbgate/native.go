package dbgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

const (
	wireLimit   = 2 << 20
	maxPrepared = 32
	maxParams   = 128
)

var (
	errProtocol    = errors.New("dbgate: invalid client message")
	errLogin       = errors.New("dbgate: access denied")
	errUnsupported = errors.New("Этот режим не поддерживается шлюзом")
)

type nativeConn struct {
	ctx     context.Context
	cancel  context.CancelFunc
	raw     net.Conn
	tls     *tls.Conn
	reader  *nativeReader
	login   Login
	open    OpenSession
	session Session
	tx      bool
}

// Serve takes ownership of a single admission and its client transport. No
// target credentials, server metadata or protocol packets cross the gateway.
func Serve(ctx context.Context, c net.Conn, login Login, open OpenSession) error {
	defer c.Close()
	if login.Username == "" || login.Code == "" || login.Database == "" || login.TLS == nil || open == nil {
		return errLogin
	}
	ctx, cancel := context.WithCancel(ctx)
	n := &nativeConn{ctx: ctx, cancel: cancel, raw: c, login: login, open: open}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer func() {
		cancel()
		stop()
		if n.session != nil {
			n.session.Close()
		}
	}()
	if err := c.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return err
	}
	switch login.Protocol {
	case "postgres":
		return n.postgres()
	case "mysql":
		return n.mysql()
	default:
		return errProtocol
	}
}

func (n *nativeConn) secure() error {
	cfg := n.login.TLS.Clone()
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	n.tls = tls.Server(n.raw, cfg)
	if err := n.tls.HandshakeContext(n.ctx); err != nil {
		return err
	}
	n.reader = &nativeReader{chunks: make(chan []byte, 128)}
	go n.readClient()
	return nil
}

// Keep reading during Open and Query so a disconnect cancels target work
// even if a pipelined Sync is waiting. Bound read-ahead to 128 TLS records.
type nativeReader struct {
	chunks  chan []byte
	pending []byte
}

func (n *nativeConn) readClient() {
	defer close(n.reader.chunks)
	defer n.cancel()
	var buf [16 << 10]byte
	for {
		count, err := n.tls.Read(buf[:])
		if count > 0 {
			select {
			case n.reader.chunks <- bytes.Clone(buf[:count]):
			default:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *nativeReader) Read(p []byte) (int, error) {
	if len(r.pending) == 0 {
		chunk, ok := <-r.chunks
		if !ok {
			return 0, io.EOF
		}
		r.pending = chunk
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (n *nativeConn) authenticate(user, database, code string) error {
	match := func(a, b string) int {
		x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
		return subtle.ConstantTimeCompare(x[:], y[:])
	}
	if match(user, n.login.Username)&match(database, n.login.Database)&match(code, n.login.Code) != 1 || n.ctx.Err() != nil {
		return errLogin
	}
	session, err := n.open(n.ctx)
	n.session = session
	if err != nil || session == nil {
		return errLogin
	}
	return n.raw.SetDeadline(time.Time{})
}

func (n *nativeConn) query(sql string, args ...any) (Result, error) {
	if err := n.ctx.Err(); err != nil {
		return Result{}, err
	}
	if n.login.AllowMetadata && strings.HasPrefix(sql, metadataPrefix) {
		m, valid := parseMetadata(sql)
		session, ok := n.session.(MetadataSession)
		if len(args) != 0 || !valid || !ok {
			return Result{Transaction: n.tx}, n.denied(sql, errPolicy)
		}
		r, err := session.Metadata(n.ctx, m)
		n.tx = r.Transaction
		return r, err
	}
	if err := Check(n.login.Protocol, n.login.Control, sql); err != nil {
		return Result{Transaction: n.tx}, n.refused("denied-query", sql, err)
	}
	r, err := n.session.Query(n.ctx, sql, args...)
	n.tx = r.Transaction
	return r, err
}

func (n *nativeConn) command(stage, sql string) error {
	if n.login.Command != nil {
		return n.login.Command(stage, sql)
	}
	if (stage == "denied" || strings.HasPrefix(stage, "denied-")) && n.login.Denied != nil {
		n.login.Denied()
	}
	return nil
}

func (n *nativeConn) denied(sql string, reason error) error {
	return n.refused("denied", sql, reason)
}

func (n *nativeConn) refused(stage, sql string, reason error) error {
	if err := n.command(stage, sql); err != nil {
		return err
	}
	return reason
}

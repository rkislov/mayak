package spice

import (
	"context"
	"errors"
	"io"
	"sync"
)

// Binding comes from trusted session state, never from a client-supplied ID alone.
type Binding struct {
	Owner, Session, Target string
	Generation             uint64
}

type Channel uint8

const (
	Main Channel = iota + 1
	Display
	Inputs
	Cursor
)

// Session owns one authenticated main channel and device zero of each allowed type.
type Session struct {
	mu       sync.Mutex
	binding  Binding
	channels map[Channel]io.Closer
}

func NewSession(b Binding, main io.Closer) (*Session, error) {
	if b.Owner == "" || b.Session == "" || b.Target == "" || b.Generation == 0 || main == nil {
		return nil, errors.New("invalid SPICE binding")
	}
	return &Session{binding: b, channels: map[Channel]io.Closer{Main: main}}, nil
}

// Attach takes ownership only on success. Callers must close rejected connections.
func (s *Session) Attach(b Binding, ch Channel, id uint8, c io.Closer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.channels == nil || s.binding != b || ch < Display || ch > Cursor || id != 0 || c == nil || s.channels[ch] != nil {
		return errors.New("SPICE channel denied")
	}
	s.channels[ch] = c
	return nil
}

// Close must be called on revocation or MAIN disconnect.
func (s *Session) Close() error {
	s.mu.Lock()
	channels := s.channels
	s.channels = nil
	s.mu.Unlock()
	var err error
	for _, c := range channels {
		err = errors.Join(err, c.Close())
	}
	return err
}

// Serve runs the authenticated MAIN reader. Losing MAIN or revoking the
// context terminates all attached transports, including a blocked MAIN read.
func Serve(ctx context.Context, b Binding, main io.ReadCloser, readMain func(*Session, io.Reader) error) error {
	s, err := NewSession(b, main)
	if err != nil {
		return err
	}
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- s.Close() })
	defer s.Close()
	err = readMain(s, main)
	if !stop() {
		return errors.Join(ctx.Err(), <-closed)
	}
	return errors.Join(err, s.Close())
}

package dbvideo

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type frame struct {
	jpeg []byte
	ack  chan struct{}
}

// Recording serializes all encoder and file operations on one worker.
// The unbuffered handoff backpressures the display, never dropping a frame.
type Recording struct {
	input         chan frame
	closing, done chan struct{}
	once          sync.Once
	start         atomic.Pointer[time.Time]
	duration      time.Duration
	err           error
}

func (s *Store) Start(session string) (*Recording, error) {
	return s.start(session, maxDuration)
}

func (s *Store) start(session string, duration time.Duration) (*Recording, error) {
	if s.ffmpeg == "" {
		return nil, errEncoder
	}
	w, err := s.create(session)
	if err != nil {
		return nil, err
	}
	enc, err := startEncoder(s.ffmpeg)
	if err != nil {
		w.file.Close()
		return nil, err
	}
	r := &Recording{input: make(chan frame), closing: make(chan struct{}), done: make(chan struct{})}
	go r.run(enc, w, duration)
	return r, nil
}

// Frame returns only after this frame is encoded and durably recorded.
// The caller may reuse the JPEG buffer immediately on return.
func (r *Recording) Frame(jpeg []byte) error {
	f := frame{jpeg, make(chan struct{})}
	select {
	case r.input <- f:
		select {
		case <-f.ack:
			return nil
		case <-r.done:
		}
	case <-r.closing:
		return io.ErrClosedPipe
	case <-r.done:
	}
	if r.err != nil {
		return r.err
	}
	return io.ErrClosedPipe
}

// Done closes on both failure and normal shutdown. Close returns the cause.
func (r *Recording) Done() <-chan struct{} { return r.done }

func (r *Recording) Elapsed() time.Duration {
	select {
	case <-r.done:
		return r.duration
	default:
		if start := r.start.Load(); start != nil {
			return min(time.Since(*start), maxDuration)
		}
		return 0
	}
}

func (r *Recording) Close() (time.Duration, error) {
	r.once.Do(func() { close(r.closing) })
	<-r.done
	return r.duration, r.err
}

func (r *Recording) run(enc *encoder, w *writer, duration time.Duration) {
	defer close(r.done)
	err := r.capture(enc, w, duration)
	r.duration = time.Duration(len(w.sizes)) * step
	// A size or time cap is a clean boundary between complete frames.
	// Preserve the encrypted recording but report the limit to the broker.
	finish := err == nil || errors.Is(err, ErrLimit) && len(w.sizes) > 0
	if stopErr := enc.stop(finish); stopErr != nil && finish {
		err = stopErr
	} else if finish {
		if indexErr := w.finish(); indexErr != nil {
			err = indexErr
		}
	}
	if closeErr := w.file.Close(); closeErr != nil && finish {
		err = errStore
	}
	r.err = err
}

func (r *Recording) capture(enc *encoder, w *writer, duration time.Duration) error {
	ticker := time.NewTicker(step)
	defer ticker.Stop()
	limit := time.NewTimer(maxDuration)
	defer limit.Stop()
	var last []byte
	defer func() { clear(last) }()
	var start time.Time
	// Hold a slot open for new input until the end of its frame interval.
	// Fill expired slots with the previous screen, including long idle gaps.
	fill := func(now time.Time, final bool) error {
		if start.IsZero() {
			return nil
		}
		elapsed := min(now.Sub(start), duration)
		if final {
			elapsed += step - 1
		}
		needed := int(elapsed / step)
		if needed-len(w.sizes) > 2*fps {
			return errEncoder
		}
		for len(w.sizes) < needed {
			if err := enc.encode(w, last); err != nil {
				return err
			}
		}
		if len(w.sizes) >= int(duration/step) {
			return ErrLimit
		}
		return nil
	}
	for {
		select {
		case <-enc.exited:
			return errEncoder
		case <-limit.C:
			if err := fill(time.Now(), true); err != nil {
				return err
			}
			return ErrLimit
		case <-r.closing:
			return fill(time.Now(), true)
		case <-ticker.C:
			if err := fill(time.Now(), false); err != nil {
				return err
			}
		case f := <-r.input:
			if err := checkFrame(f.jpeg); err != nil {
				return err
			}
			if !start.IsZero() {
				now := time.Now()
				if err := fill(now, false); err != nil {
					return err
				}
				if wait := start.Add(time.Duration(len(w.sizes)) * step).Sub(now); wait > 0 {
					time.Sleep(wait)
				}
			}
			if err := enc.encode(w, f.jpeg); err != nil {
				return err
			}
			clear(last)
			last = append(last[:0], f.jpeg...)
			if start.IsZero() {
				start = time.Now()
				r.start.Store(&start)
				limit.Reset(duration)
			}
			close(f.ack)
		}
	}
}

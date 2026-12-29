package spice

import (
	"sync"
	"testing"
)

type socket struct{ closed int }

func (c *socket) Close() error { c.closed++; return nil }

func TestSession(t *testing.T) {
	b := Binding{"user", "session", "endpoint", 1}
	var main, display, inputs, cursor socket
	s, err := NewSession(b, &main)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Binding{{"other", "session", "endpoint", 1}, {"user", "other", "endpoint", 1}, {"user", "session", "other", 1}, {"user", "session", "endpoint", 2}} {
		if s.Attach(bad, Display, 0, &display) == nil {
			t.Fatal("foreign channel")
		}
	}
	if s.Attach(b, Display, 1, &display) == nil || s.Attach(b, 5, 0, &display) == nil {
		t.Fatal("unexpected device")
	}
	for ch, c := range map[Channel]*socket{Display: &display, Inputs: &inputs, Cursor: &cursor} {
		if s.Attach(b, ch, 0, c) != nil || s.Attach(b, ch, 0, c) == nil {
			t.Fatal(ch)
		}
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { s.Close() })
	}
	wg.Wait()
	if s.Attach(b, Display, 0, &display) == nil || main.closed != 1 || display.closed != 1 || inputs.closed != 1 || cursor.closed != 1 {
		t.Fatal("revocation")
	}
}

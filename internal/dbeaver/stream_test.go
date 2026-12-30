package dbeaver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	cfg, _ := fakeConfig(t, "")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Image = testImage
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Config{
		{Podman: "podman", Image: cfg.Image, FFmpeg: cfg.FFmpeg},
		{Podman: cfg.Podman, Image: cfg.Image, FFmpeg: "ffmpeg"},
		{Podman: filepath.Dir(f), Image: cfg.Image, FFmpeg: cfg.FFmpeg},
		{Podman: cfg.Podman, Image: cfg.Image, FFmpeg: f},
		{Podman: cfg.Podman, Image: "latest", FFmpeg: cfg.FFmpeg},
		{Podman: cfg.Podman, Image: strings.ToUpper(testImage), FFmpeg: cfg.FFmpeg},
		{Podman: cfg.Podman, Image: testImage[:63], FFmpeg: cfg.FFmpeg},
		{Podman: cfg.Podman, Image: testImage + "\n", FFmpeg: cfg.FFmpeg},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted invalid configuration %+v", bad)
		}
	}
}

func TestInput(t *testing.T) {
	for _, in := range []Input{
		{Type: "move"}, {Type: "down", X: 1279, Y: 799, Button: 3}, {Type: "up", Button: 1},
		{Type: "wheel", Delta: -5}, {Type: "wheel", Delta: 5}, {Type: "keyDown", Code: "ControlLeft"},
		{Type: "keyUp", Code: "Digit0"}, {Type: "keyDown", Code: "F12"}, {Type: "keyUp", Code: "NumpadAdd"},
		{Type: "keyDown", Code: "ArrowRight"}, {Type: "reset"}, {Type: "close"},
	} {
		if !in.Valid() {
			t.Errorf("valid input rejected %+v", in)
		}
	}
	for _, in := range []Input{
		{}, {Type: "paste"}, {Type: "start"}, {Type: "move", X: -1}, {Type: "move", X: 1280}, {Type: "move", Y: 800},
		{Type: "move", Button: 1}, {Type: "down"}, {Type: "up", Button: 4}, {Type: "down", Button: 1, Code: "KeyA"},
		{Type: "wheel"}, {Type: "wheel", Delta: -6}, {Type: "wheel", Delta: 6}, {Type: "wheel", Delta: 1, Button: 1},
		{Type: "keyUp", Code: "F13"}, {Type: "keyDown", Code: "KeyA", Y: 1}, {Type: "keyDown", Code: "a"},
		{Type: "keyDown", Code: "KeyA\n"}, {Type: "keyUp", Code: "Control"}, {Type: "reset", Code: "Escape"},
		{Type: "close", X: 1},
	} {
		if in.Valid() {
			t.Errorf("invalid input accepted %+v", in)
		}
	}
}

func TestFraming(t *testing.T) {
	for _, bad := range []struct {
		kind byte
		n    uint32
	}{
		{'F', 0}, {'F', maxFrame + 1}, {'O', 0}, {'O', 2}, {'D', 1}, {'D', maxChunk + 2},
		{'E', 0}, {'Q', 1}, {'I', 0}, {'C', 0}, {'G', 0}, {'Z', 0xffffffff},
	} {
		h := binary.BigEndian.AppendUint32([]byte{bad.kind}, bad.n)
		if _, err := receive(bytes.NewReader(h)); !errors.Is(err, errProtocol) {
			t.Errorf("invalid frame %v: %v", bad, err)
		}
	}
	for _, p := range []packet{{'F', make([]byte, maxFrame)}, {'Q', nil}, {'D', make([]byte, maxChunk+1)}} {
		var b bytes.Buffer
		if err := p.write(&b); err != nil {
			t.Fatal(err)
		}
		got, err := receive(&b)
		if err != nil || p.kind != got.kind || !bytes.Equal(p.data, got.data) {
			t.Fatal("incorrect framing")
		}
	}
}

func TestConnectionBounds(t *testing.T) {
	b := newBridge(func(c net.Conn) { io.Copy(io.Discard, c) })
	defer func() { b.closeAll(); b.wg.Wait() }()
	if b.open(0) == nil {
		t.Fatal("accepted id 0")
	}
	for id := byte(1); id <= maxLinks; id++ {
		if err := b.open(id); err != nil {
			t.Fatal(err)
		}
	}
	if b.open(5) == nil {
		t.Fatal("too many connections")
	}
	b.close(2)
	if b.open(2) == nil {
		t.Fatal("recycled an id")
	}
	if err := b.open(5); err != nil {
		t.Fatal(err)
	}
	if b.route(packet{'D', []byte{9, 1}}, nil) == nil {
		t.Fatal("accepted unknown id")
	}
}

func TestFrameDeadline(t *testing.T) {
	for _, started := range []bool{false, true} {
		b := newBridge(nil)
		rx, tx := make(chan packet, 1), make(chan packet, 1)
		if started {
			rx <- packet{'F', []byte{1}}
		}
		err := b.dispatch(t.Context(), nil, nil, func([]byte) error { return nil }, rx, tx, 20*time.Millisecond, 20*time.Millisecond)
		if !errors.Is(err, errTimeout) {
			t.Fatalf("expected frame timeout: %v", err)
		}
		if (len(tx) == 1) != started {
			t.Fatal("unexpected startup acknowledgment")
		}
	}
}

func TestNoTrafficBeforeRecording(t *testing.T) {
	b := newBridge(func(net.Conn) { t.Error("early connection") })
	defer func() { b.closeAll(); b.wg.Wait() }()
	rx, tx := make(chan packet, 1), make(chan packet, 1)
	rx <- packet{'O', []byte{1}}
	if !errors.Is(b.dispatch(t.Context(), nil, nil, nil, rx, tx, time.Second, time.Second), errProtocol) {
		t.Fatal("connection without recording")
	}
	rx <- packet{'F', []byte{42}}
	if !errors.Is(b.dispatch(t.Context(), nil, nil, func([]byte) error { return io.ErrShortWrite }, rx, tx, time.Second, time.Second), io.ErrShortWrite) || len(tx) != 0 {
		t.Fatal("sent G after frame failure")
	}
}

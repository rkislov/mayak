package dbvideo

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const session = "0123456789abcdef0123456789abcdef"

func testBox(t *testing.T, seed byte) cipher.AEAD {
	t.Helper()
	c, err := aes.NewCipher(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	box, err := cipher.NewGCMWithRandomNonce(c)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func tool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		path = "/opt/homebrew/bin/" + name
		if _, err := os.Stat(path); err != nil {
			t.Skip(name + " is not installed")
		}
	}
	return path
}

func screen(t *testing.T, c color.RGBA) []byte {
	t.Helper()
	src := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(src, src.Bounds(), image.NewUniform(c), image.Point{}, draw.Src)
	var b bytes.Buffer
	if err := jpeg.Encode(&b, src, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestWebM(t *testing.T) {
	ff, probe := tool(t, "ffmpeg"), tool(t, "ffprobe")
	dir, box := t.TempDir(), testBox(t, 7)
	s, err := Open(dir, box, ff)
	if err != nil {
		t.Fatal(err)
	}
	red := screen(t, color.RGBA{R: 255, A: 255})
	blue := screen(t, color.RGBA{B: 255, A: 255})
	r, err := s.Start(session)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Elapsed() != 0 {
		t.Fatal("clock started before first frame")
	}
	if err := r.Frame(red); err != nil {
		t.Fatal(err)
	}
	before := r.Elapsed()
	if _, err := s.Reader(session); !errors.Is(err, ErrCorrupt) {
		t.Fatal("unfinished video available")
	}
	time.Sleep(6 * step)
	if err := r.Frame(blue); err != nil {
		t.Fatal(err)
	}
	clear(blue)
	// Allow a full keyframe interval, without providing any further images.
	time.Sleep(14 * step)
	elapsed := r.Elapsed()
	duration, err := r.Close()
	if err != nil || before >= step || duration < elapsed || duration > elapsed+2*step || duration < 20*step {
		t.Fatalf("capture timing %v %v %v: %v", before, elapsed, duration, err)
	}
	if d, err := r.Close(); err != nil || d != duration {
		t.Fatal("repeated close", d, err)
	}
	if err := r.Frame(red); err == nil {
		t.Fatal("accepted frame after close")
	}
	select {
	case <-r.Done():
	default:
		t.Fatal("worker survived close")
	}
	s, err = Open(dir, box, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start("ff" + session[2:]); err == nil {
		t.Fatal("read-only store accepted a recording")
	}
	reader, err := s.Reader(session)
	if err != nil {
		t.Fatal(err)
	}
	full, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	command := func(in []byte, bin string, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdin = bytes.NewReader(in)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v %s", bin, err, stderr.String())
		}
		return out
	}
	out := command(full, probe, "-v", "error", "-show_entries", "stream=codec_name,width,height,r_frame_rate:format=duration:frame=pts,key_frame", "-of", "json", "pipe:0")
	var meta struct {
		Streams []struct {
			Codec         string `json:"codec_name"`
			Rate          string `json:"r_frame_rate"`
			Width, Height int
		}
		Format struct{ Duration string }
		Frames []struct {
			Pts int
			Key int `json:"key_frame"`
		}
	}
	if err := json.Unmarshal(out, &meta); err != nil || len(meta.Streams) != 1 {
		t.Fatalf("%s %v", out, err)
	}
	st := meta.Streams[0]
	if st.Codec != "vp8" || st.Rate != "8/1" || st.Width != width || st.Height != height ||
		len(meta.Frames) != int(duration/step) || meta.Format.Duration != fmt.Sprintf("%.6f", duration.Seconds()) {
		t.Fatalf("invalid stream or duration: %s", out)
	}
	keyframes := 0
	for i, frame := range meta.Frames {
		if frame.Pts != i*millis {
			t.Fatalf("frame %d pts=%d", i, frame.Pts)
		}
		keyframes += frame.Key
	}
	if keyframes < 2 {
		t.Fatal("missing seek points")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		video, err := s.Reader(session)
		if err != nil {
			http.Error(w, "unavailable", 500)
			return
		}
		defer video.Close()
		w.Header().Set("Content-Type", "video/webm")
		http.ServeContent(w, req, "test.webm", time.Time{}, video)
	})
	for _, part := range [][2]int{{0, 15}, {128, len(full) - 30}, {len(full) - 64, len(full) - 1}} {
		req := httptest.NewRequest("GET", "/video", nil)
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", part[0], part[1]))
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != 206 || !bytes.Equal(res.Body.Bytes(), full[part[0]:part[1]+1]) {
			t.Fatal("range", part, res.Code)
		}
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	for _, sample := range []struct {
		at      float64
		channel int
	}{{0, 0}, {.4, 0}, {2.25, 2}} {
		pixel := command(nil, ff, "-v", "error", "-nostdin", "-ss", strconv.FormatFloat(sample.at, 'f', 3, 64),
			"-i", server.URL, "-frames:v", "1", "-vf", "scale=1:1,format=rgb24", "-f", "rawvideo", "pipe:1")
		if len(pixel) != 3 || pixel[sample.channel] < 200 {
			t.Fatalf("seek %.2f got %v", sample.at, pixel)
		}
	}
}

func TestIntegrity(t *testing.T) {
	dir, box := t.TempDir(), testBox(t, 1)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, box, bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, box, "ffmpeg"); err == nil {
		t.Fatal("relative executable accepted")
	}
	for _, bad := range []string{"", "../" + session, session + "/file", "/tmp/file", session + "0"} {
		if _, err := s.Start(bad); err == nil {
			t.Fatal("invalid id")
		}
		if _, err := s.Reader(bad); err == nil {
			t.Fatal("invalid read id")
		}
	}
	w, err := s.create(session)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("private screen "), 100)
	for i := 0; i < 5; i++ {
		if err := w.append(payload, i%2 == 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.finish(); err != nil {
		t.Fatal(err)
	}
	w.file.Close()
	if _, err := s.create(session); err == nil {
		t.Fatal("overwritten recording")
	}
	path := filepath.Join(s.dir, session+suffix)
	ciphertext, err := os.ReadFile(path)
	if err != nil || bytes.Contains(ciphertext, payload[:64]) {
		t.Fatal("unencrypted video", err)
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("video permissions")
	}
	r, err := s.Reader(session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Seek(-1, io.SeekStart); err == nil {
		t.Fatal("negative seek")
	}
	r.Close()
	bad, err := Open(dir, testBox(t, 2), bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Reader(session); !errors.Is(err, ErrCorrupt) {
		t.Fatal("wrong key accepted")
	}
	other := "ff" + session[2:]
	if err := os.WriteFile(filepath.Join(s.dir, other+suffix), ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reader(other); !errors.Is(err, ErrCorrupt) {
		t.Fatal("session substitution")
	}
	flipped := bytes.Clone(ciphertext)
	flipped[40] ^= 1
	// Alter a cluster after index verification but before the HTTP reader
	// reaches it. The per-cluster tag must still stop the stream.
	open, err := s.Reader(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, flipped, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, open); !errors.Is(err, ErrCorrupt) {
		t.Fatal("released modified cluster", err)
	}
	open.Close()
	reordered := bytes.Clone(ciphertext)
	n := len(payload) + box.Overhead()
	copy(reordered, ciphertext[n:n*2])
	copy(reordered[n:], ciphertext[:n])
	badIndex := bytes.Clone(ciphertext)
	badIndex[len(badIndex)-1] ^= 1
	for _, invalid := range [][]byte{flipped, reordered, badIndex, ciphertext[:len(ciphertext)-1], ciphertext[:n*2]} {
		if err := os.WriteFile(path, invalid, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Reader(session); !errors.Is(err, ErrCorrupt) {
			t.Fatal("corrupt data accepted", err)
		}
	}
}

func TestFailureStopsRecording(t *testing.T) {
	ff := tool(t, "ffmpeg")
	s, err := Open(t.TempDir(), testBox(t, 4), ff)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Start(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Frame([]byte("not JPEG")); !errors.Is(err, errFrame) {
		t.Fatal(err)
	}
	select {
	case <-r.Done():
	case <-time.After(time.Second):
		t.Fatal("missing failure notification")
	}
	if _, err := r.Close(); !errors.Is(err, errFrame) {
		t.Fatal("lost capture failure", err)
	}
	if _, err := s.Reader(session); !errors.Is(err, ErrCorrupt) {
		t.Fatal("accepted recording after failure")
	}
}

func TestEncoderExitStopsIdleRecording(t *testing.T) {
	bin, err := exec.LookPath("false")
	if err != nil {
		t.Skip("requires a process which exits immediately")
	}
	s, err := Open(t.TempDir(), testBox(t, 6), bin)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Start(session)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	select {
	case <-r.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("exited encoder went unnoticed")
	}
	if _, err := r.Close(); !errors.Is(err, errEncoder) {
		t.Fatal("lost encoder failure", err)
	}
}

func TestTimeLimitPreservesRecording(t *testing.T) {
	ff := tool(t, "ffmpeg")
	s, err := Open(t.TempDir(), testBox(t, 5), ff)
	if err != nil {
		t.Fatal(err)
	}
	const duration = 4 * step
	r, err := s.start(session, duration)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Frame(screen(t, color.RGBA{G: 255, A: 255})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("duration cap ignored")
	}
	if d, err := r.Close(); d != duration || !errors.Is(err, ErrLimit) {
		t.Fatal(d, err)
	}
	video, err := s.Reader(session)
	if err != nil {
		t.Fatal(err)
	}
	defer video.Close()
	if _, err := io.Copy(io.Discard, video); err != nil {
		t.Fatal(err)
	}
}

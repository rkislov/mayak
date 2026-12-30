package dbvideo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/jpeg"
	"io"
	"os"
	"os/exec"
	"time"
)

type encoder struct {
	cmd     *exec.Cmd
	in, out *os.File
	exited  chan struct{}
	err     error
}

// Multipart JPEG carries explicit lengths, avoiding both a raw RGBA pipe
// and a parser that would wait for the next image before emitting a packet.
func startEncoder(path string) (*encoder, error) {
	cmd := exec.Command(path, "-hide_banner", "-nostdin", "-loglevel", "error",
		"-xerror", "-filter_threads", "1", "-f", "mpjpeg", "-r", "8", "-probesize", "32",
		"-analyzeduration", "1", "-fpsprobesize", "0", "-threads", "1", "-c:v", "mjpeg",
		"-err_detect", "explode", "-fflags", "+noparse+nofillin", "-i", "pipe:0",
		"-an", "-pix_fmt", "yuv420p", "-c:v", "libvpx", "-deadline", "realtime", "-cpu-used", "6",
		"-threads", "2", "-lag-in-frames", "0", "-auto-alt-ref", "0", "-b:v", "2500k", "-g", "16",
		"-flush_packets", "1", "-f", "ivf", "pipe:1")
	// In particular, do not inherit FFREPORT or a user-selected log path.
	cmd.Env = []string{"LC_ALL=C"}
	input, in, err := os.Pipe()
	if err != nil {
		return nil, errEncoder
	}
	defer input.Close()
	out, output, err := os.Pipe()
	if err != nil {
		in.Close()
		return nil, errEncoder
	}
	defer output.Close()
	cmd.Stdin, cmd.Stdout = input, output
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, errEncoder
	}
	p := &encoder{cmd: cmd, in: in, out: out, exited: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

func checkFrame(jpg []byte) error {
	if len(jpg) > maxPacket || !bytes.HasSuffix(jpg, []byte{0xff, 0xd9}) {
		return errFrame
	}
	config, err := jpeg.DecodeConfig(bytes.NewReader(jpg))
	if err != nil || config.Width != width || config.Height != height {
		return errFrame
	}
	return nil
}

func (p *encoder) encode(w *writer, jpg []byte) error {
	i := len(w.sizes)
	if i >= maxFrames {
		return ErrLimit
	}
	timer := time.AfterFunc(3*time.Second, func() { p.cmd.Process.Kill() })
	defer timer.Stop()
	if _, err := fmt.Fprintf(p.in, "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(jpg)); err != nil {
		return errEncoder
	}
	if _, err := p.in.Write(jpg); err != nil {
		return errEncoder
	}
	if _, err := p.in.Write([]byte("\r\n")); err != nil {
		return errEncoder
	}
	le := binary.LittleEndian
	if i == 0 {
		var h [32]byte
		if _, err := io.ReadFull(p.out, h[:]); err != nil || string(h[:4]) != "DKIF" ||
			le.Uint16(h[4:]) != 0 || le.Uint16(h[6:]) != 32 || string(h[8:12]) != "VP80" ||
			le.Uint16(h[12:]) != width || le.Uint16(h[14:]) != height ||
			le.Uint32(h[16:]) != fps || le.Uint32(h[20:]) != 1 {
			return errEncoder
		}
	}
	var packet [12]byte
	if _, err := io.ReadFull(p.out, packet[:]); err != nil || le.Uint64(packet[4:]) != uint64(i) {
		return errEncoder
	}
	n := le.Uint32(packet[:])
	if n < 3 || n > maxPacket {
		return errEncoder
	}
	vp8 := make([]byte, n)
	if _, err := io.ReadFull(p.out, vp8); err != nil {
		return errEncoder
	}
	key := vp8[0]&1 == 0
	if i == 0 && !key || vp8[0]&0x10 == 0 {
		return errEncoder
	}
	if key && (n < 10 || !bytes.Equal(vp8[3:6], []byte{0x9d, 1, 0x2a}) ||
		le.Uint16(vp8[6:])&0x3fff != width || le.Uint16(vp8[8:])&0x3fff != height) {
		return errEncoder
	}
	return w.append(cluster(i, vp8, key), key)
}

func (p *encoder) stop(graceful bool) error {
	defer p.out.Close()
	p.in.Close()
	if !graceful {
		p.cmd.Process.Kill()
	}
	timer := time.AfterFunc(3*time.Second, func() { p.cmd.Process.Kill() })
	defer timer.Stop()
	<-p.exited
	if p.err != nil {
		return errEncoder
	}
	var extra [1]byte
	if n, err := p.out.Read(extra[:]); n != 0 || err != io.EOF {
		return errEncoder
	}
	return nil
}

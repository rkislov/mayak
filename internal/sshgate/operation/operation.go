// Package operation defines the closed request vocabulary and framing shared
// by the SSH gateway and the target-side executor. It has no SSH dependencies.
package operation

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	Executor       = "mayak-ssh-exec"
	LegacyGreeting = "MAYAK-SSH-EXEC/1\n"
	Greeting       = "MAYAK-SSH-EXEC/2\n"
	MaxLine        = 128
	MaxOutput      = 64 << 10
)

// Requests are newline-terminated canonical ASCII operations. Each response
// starts with an exit status and a four-byte network-order payload size.
func WriteResult(w io.Writer, code int, data []byte) error {
	if code < 0 || code > 255 || len(data) > MaxOutput {
		return errors.New("invalid execution result")
	}
	header := [5]byte{byte(code)}
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func ReadResult(r io.Reader) (int, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n > MaxOutput {
		return 0, nil, errors.New("execution result too large")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return int(header[0]), data, err
}

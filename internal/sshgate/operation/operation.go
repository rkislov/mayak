// Package operation defines the closed request vocabulary and framing shared
// by the SSH gateway and the target-side executor. It has no SSH dependencies.
package operation

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
)

const (
	Executor  = "mayak-ssh-exec"
	Greeting  = "MAYAK-SSH-EXEC/1\n"
	MaxLine   = 128
	MaxOutput = 64 << 10
)

type spec struct {
	path    string
	options []string
}

// Never accept paths, usernames, formats, dates or other free-form arguments.
var programs = map[string]spec{
	"id":     {"/usr/bin/id", []string{"-u", "-g", "-G", "-un", "-gn"}},
	"uname":  {"/usr/bin/uname", []string{"-a", "-s", "-r", "-v", "-m", "-n"}},
	"uptime": {"/usr/bin/uptime", []string{"-p", "-s"}},
	"date":   {"/usr/bin/date", []string{"-u", "-R", "-I", "-Is"}},
}

// Names returns a stable list for the policy editor.
func Names() []string {
	names := make([]string, 0, len(programs))
	for name := range programs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func Known(name string) bool { _, ok := programs[name]; return ok }

func Usage(name string) string {
	return name + " [" + strings.Join(programs[name].options, "|") + "]"
}

// Parse normalizes ASCII spaces and tabs. A successful parse returns a fixed
// absolute path and at most one option from the corresponding enumeration.
func Parse(line string) (string, []string, bool) {
	if len(line) > MaxLine {
		return "", nil, false
	}
	for i := range len(line) {
		if line[i] != '\t' && (line[i] < ' ' || line[i] > '~') {
			return "", nil, false
		}
	}
	words := strings.Fields(line)
	if len(words) < 1 || len(words) > 2 {
		return "", nil, false
	}
	p, ok := programs[words[0]]
	if !ok || (len(words) == 2 && !slices.Contains(p.options, words[1])) {
		return "", nil, false
	}
	return p.path, words[1:], true
}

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

// Command mayak-ssh-exec is the target-side SSH operation executor. Install
// it as a root-owned executable for an unprivileged account with sshd
// ForceCommand, DisableForwarding yes, PermitTTY no and PermitUserRC no.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/sshgate/operation"
	"golang.org/x/term"
)

func main() {
	original, forced := os.LookupEnv("SSH_ORIGINAL_COMMAND")
	if len(os.Args) != 1 || (forced && original != operation.Executor) ||
		os.Getuid() <= 0 || os.Geteuid() != os.Getuid() || os.Getgid() <= 0 || os.Getegid() != os.Getgid() ||
		os.Getenv("SSH_TTY") != "" || term.IsTerminal(0) || term.IsTerminal(1) || term.IsTerminal(2) {
		os.Exit(126)
	}
	if err := serve(os.Stdin, os.Stdout); err != nil {
		os.Exit(125)
	}
}

func serve(in io.Reader, out io.Writer) error {
	if _, err := io.WriteString(out, operation.Greeting); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(in, operation.MaxLine+1)
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return nil
		}
		if err != nil {
			return errors.New("invalid operation frame")
		}
		request := string(line[:len(line)-1])
		path, args, ok := operation.Parse(request)
		if fields := strings.Fields(request); len(fields) > 0 && operation.Custom(fields[0]) {
			path, args, ok = resolveCustom(fields[0], request)
		}
		if !ok {
			return errors.New("invalid operation")
		}
		code, data := run(path, args)
		if err := operation.WriteResult(out, code, data); err != nil {
			return err
		}
	}
}

type limitedOutput struct {
	buf      bytes.Buffer
	overflow bool
	cancel   context.CancelFunc
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > operation.MaxOutput-w.buf.Len() {
		w.overflow = true
		w.cancel()
		return 0, errors.New("output limit exceeded")
	}
	return w.buf.Write(p)
}

func run(path string, args []string) (int, []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TZ=UTC"}
	cmd.WaitDelay = time.Second
	// Stdin stays nil (/dev/null). os/exec serializes writes to the same writer.
	out := &limitedOutput{cancel: cancel}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	switch {
	case out.overflow:
		return 125, []byte("Output limit exceeded\n")
	case ctx.Err() != nil:
		return 124, []byte("Operation timed out\n")
	case err == nil:
		return 0, out.buf.Bytes()
	case cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 0:
		return cmd.ProcessState.ExitCode(), out.buf.Bytes()
	default:
		return 126, []byte("Operation unavailable\n")
	}
}

package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rkislov/mayak/internal/sshgate/operation"
)

func TestExecutorFrames(t *testing.T) {
	for _, binary := range []string{"/usr/bin/id", "/usr/bin/uname"} {
		if _, err := os.Stat(binary); err != nil {
			t.Skip("requires id and uname in /usr/bin")
		}
	}
	var out bytes.Buffer
	if err := serve(strings.NewReader("id -u\nuname -s\n"), &out); err != nil {
		t.Fatal(err)
	}
	if string(out.Next(len(operation.Greeting))) != operation.Greeting {
		t.Fatal("missing greeting")
	}
	for range 2 {
		code, data, err := operation.ReadResult(&out)
		if code != 0 || len(data) == 0 || err != nil {
			t.Fatalf("executor: status %d, bytes %d, err %v", code, len(data), err)
		}
	}
	if out.Len() != 0 {
		t.Fatal("trailing response bytes")
	}
}

func TestExecutorRejectsInvalidRequest(t *testing.T) {
	for _, line := range []string{"id", "id -g -u\n", "id other\n", "date -f /etc/group\n", "id; uname\n", "/usr/bin/id\n",
		"uname \x00-s\n", "id\r\n", "sh\n", strings.Repeat("x", operation.MaxLine+1) + "\nid\n"} {
		var out bytes.Buffer
		if err := serve(strings.NewReader(line), &out); err == nil || out.String() != operation.Greeting {
			t.Fatalf("request %q was processed", line)
		}
	}
}

func TestOutputLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &limitedOutput{cancel: cancel}
	if _, err := out.Write(make([]byte, operation.MaxOutput)); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write([]byte("!")); err == nil || !out.overflow || ctx.Err() == nil || out.buf.Len() != operation.MaxOutput {
		t.Fatal("overflow did not terminate operation")
	}
}

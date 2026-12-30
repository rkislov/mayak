package operation

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestOptions(t *testing.T) {
	for _, s := range []string{"id", "id -un", "uname -a", "date -u", "date -Is", "uptime -s"} {
		words := strings.Fields(s)
		path, args, ok := Parse(s)
		if !ok || path != "/usr/bin/"+words[0] || !slices.Equal(args, words[1:]) {
			t.Fatalf("unexpected parse: %q", s)
		}
	}
	for _, s := range []string{"", "date +%N", "date -u;id", "uname --help", "id -u root", "id\nuname", "uptime -a", "sh", "id " + strings.Repeat(" ", MaxLine)} {
		if _, _, ok := Parse(s); ok {
			t.Fatalf("unexpected acceptance: %q", s)
		}
	}
}

func TestFraming(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("ab\ncd"), make([]byte, MaxOutput)} {
		var out bytes.Buffer
		if err := WriteResult(&out, 255, data); err != nil {
			t.Fatal(err)
		}
		code, got, err := ReadResult(&out)
		if err != nil || code != 255 || !bytes.Equal(got, data) {
			t.Fatal("result mismatch")
		}
	}
	for _, b := range [][]byte{{1, 0, 1, 0, 1}, {0, 0, 0, 0, 1}, {0, 0, 0}} {
		if _, _, err := ReadResult(bytes.NewReader(b)); err == nil {
			t.Fatal("damaged result accepted")
		}
	}
	if WriteResult(io.Discard, 0, make([]byte, MaxOutput+1)) == nil || WriteResult(io.Discard, 256, nil) == nil {
		t.Fatal("oversize accepted")
	}
}

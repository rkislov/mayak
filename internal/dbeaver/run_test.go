package dbeaver

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testID = "0123456789abcdef0123456789abcdef"
const testImage = testID + testID
const testInit = "private ephemeral initialization"

var testKey = Input{Type: "keyDown", Code: "KeyA"}

// Re-execute only this test binary in place of Podman. There is no daemon,
// network, image or shell dependency and no real database credentials.
func TestMain(m *testing.M) {
	if dir := os.Getenv("MAYAK_DBEAVER_TEST_WORKER"); dir != "" {
		fakePodman(dir, os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func fakePodman(dir string, args []string) {
	name := "mayak-dbeaver-" + testID
	mode := os.Getenv("MAYAK_DBEAVER_TEST_MODE")
	switch args[0] {
	case "info":
		if !slices.Equal(args, []string{"info", "--format", "{{.Host.Security.Rootless}}"}) {
			os.Exit(41)
		}
		fmt.Println(mode != "rootful")
	case "rm":
		if !slices.Equal(args, []string{"rm", "--force", "--ignore", name}) {
			os.Exit(42)
		}
		if os.WriteFile(filepath.Join(dir, "removed"), nil, 0600) != nil {
			os.Exit(43)
		}
		if mode == "cleanup" {
			os.Exit(48)
		}
	case "run":
		if !slices.Equal(args, []string{
			"run", "--name", name, "-i", "--rm", "--pull=never", "--network=none",
			"--read-only", "--read-only-tmpfs=false", "--user=10001:10001",
			"--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=384",
			"--memory=1536m", "--cpus=2", "--log-driver=none", "--pid=private", "--ipc=private",
			"--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", "--timeout=900",
			testImage,
		}) {
			os.Exit(44)
		}
		if strings.Contains(strings.Join(os.Environ(), "\n"), testInit) {
			os.Exit(45)
		}
		fakeWorker(mode)
	default:
		os.Exit(46)
	}
}

func fakeWorker(mode string) {
	next := func(kind byte) []byte {
		var h [5]byte
		if _, err := io.ReadFull(os.Stdin, h[:]); err != nil || h[0] != kind {
			os.Exit(50)
		}
		n := binary.BigEndian.Uint32(h[1:])
		if n > maxFrame {
			os.Exit(51)
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(os.Stdin, p); err != nil {
			os.Exit(52)
		}
		return p
	}
	emit := func(kind byte, p ...byte) {
		if (packet{kind, p}).write(os.Stdout) != nil {
			os.Exit(53)
		}
	}
	if string(next('C')) != testInit {
		os.Exit(54)
	}
	if mode == "bad" {
		os.Stdout.Write([]byte{'F', 0xff, 0xff, 0xff, 0xff})
		return
	}
	if mode == "cancel" || mode == "cleanup" {
		emit('F', 1)
		next('G')
		emit('O', 1)
		io.Copy(io.Discard, os.Stdin)
		return
	}
	emit('F', 1)
	if len(next('G')) != 0 {
		os.Exit(55)
	}
	emit('F', 2)
	want, _ := json.Marshal(testKey)
	if !bytes.Equal(next('I'), want) {
		os.Exit(56)
	}
	// Closing the first JDBC service must not interrupt the desktop or a
	// concurrent connection. The second service echoes arbitrary binary.
	emit('O', 1)
	emit('O', 255)
	emit('D', 1, '!')
	if !bytes.Equal(next('E'), []byte{1}) {
		os.Exit(57)
	}
	emit('E', 1)
	emit('D', 255, 0, 254, 1)
	if !bytes.Equal(next('D'), []byte{255, 0, 254, 1}) {
		os.Exit(58)
	}
	emit('E', 255)
	emit('F', 3)
	emit('Q')
}

func fakeConfig(t *testing.T, mode string) (Config, string) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("MAYAK_DBEAVER_TEST_WORKER", dir)
	t.Setenv("MAYAK_DBEAVER_TEST_MODE", mode)
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	return Config{Podman: bin, Image: "sha256:" + testImage, FFmpeg: bin}, filepath.Join(dir, "removed")
}

func TestRun(t *testing.T) {
	cfg, removed := fakeConfig(t, "ok")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	input := make(chan Input, 1)
	var calls []string
	var served, closed atomic.Int32
	err := cfg.Run(ctx, testID, []byte(testInit), input, func(in Input) error {
		if in != testKey {
			return errors.New("wrong input")
		}
		calls = append(calls, "record")
		return nil
	}, func(jpg []byte) error {
		if len(jpg) != 1 {
			return errProtocol
		}
		calls = append(calls, fmt.Sprint(jpg[0]))
		if jpg[0] == 2 {
			input <- testKey
		}
		return nil
	}, func(c net.Conn) {
		served.Add(1)
		defer closed.Add(1)
		var b [4]byte
		n, err := c.Read(b[:])
		if err != nil || b[0] == '!' {
			return
		}
		if _, err = c.Write(b[:n]); err != nil {
			t.Error(err)
		}
		io.Copy(io.Discard, c)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"1", "2", "record", "3"}) || served.Load() != 2 || closed.Load() != 2 {
		t.Fatalf("callbacks %v, opened=%d, closed=%d", calls, served.Load(), closed.Load())
	}
	if _, err := os.Stat(removed); err != nil {
		t.Fatal("cleanup missing")
	}
}

func TestRunFailures(t *testing.T) {
	failed := errors.New("audit unavailable")
	for _, tt := range []struct {
		mode string
		want error
	}{
		{"rootful", errRootless}, {"bad", errProtocol}, {"record", failed}, {"frame", failed},
		{"cancel", context.Canceled}, {"cleanup", ErrCleanup}, {"closed", nil}, {"close", nil},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			cfg, removed := fakeConfig(t, tt.mode)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			input := make(chan Input, 1)
			var stopped atomic.Bool
			err := cfg.Run(ctx, testID, []byte(testInit), input, func(Input) error {
				if tt.mode != "record" {
					t.Error("unexpected input")
				}
				return failed
			}, func(jpg []byte) error {
				switch tt.mode {
				case "frame":
					return failed
				case "record":
					if jpg[0] == 2 {
						input <- testKey
					}
				case "closed":
					if jpg[0] == 2 {
						close(input)
					}
				case "close":
					if jpg[0] == 2 {
						input <- Input{Type: "close"}
					}
				}
				return nil
			}, func(c net.Conn) {
				cancel()
				io.Copy(io.Discard, c)
				stopped.Store(true)
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if tt.mode == "cleanup" && !errors.Is(err, context.Canceled) {
				t.Fatal("lost original reason")
			}
			if tt.mode == "cancel" && !stopped.Load() {
				t.Fatal("Run did not wait for serve")
			}
			if _, err := os.Stat(removed); (err == nil) != (tt.mode != "rootful") {
				t.Fatal("unexpected cleanup state")
			}
		})
	}
}

package contracts_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/gateway"
)

func TestIncoming(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	for _, mode := range []string{"hybrid", "legacy", "tls-only", "bad-length", "cancel", "main", "foreign", "display"} {
		t.Run(mode, func(t *testing.T) {
			protocol := "rdp"
			if mode == "main" || mode == "foreign" || mode == "display" {
				protocol = "spice"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() { done <- gateway.Inspect(ctx, server, protocol, fixture.TLS.Certificates[0]) }()
			if mode == "cancel" {
				cancel()
			} else {
				if protocol == "rdp" {
					requestRDP(t, client, mode)
				}
				if mode == "hybrid" || protocol == "spice" {
					s := tls.Client(client, &tls.Config{ServerName: "127.0.0.1", RootCAs: pool})
					if err := s.Handshake(); err != nil {
						t.Fatal(err)
					}
					if protocol == "spice" {
						requestMain(t, s, mode)
					}
				}
			}
			select {
			case err := <-done:
				if (err == nil) != (mode == "main" || mode == "hybrid") {
					t.Fatalf("Inspect: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Inspect did not terminate")
			}
		})
	}
}

func requestRDP(t *testing.T, client net.Conn, mode string) {
	t.Helper()
	req := []byte{3, 0, 0, 11, 6, 224, 0, 0, 0, 0, 0}
	if mode != "legacy" {
		req = append(req, []byte("Cookie: mstshash=demo\r\n")...)
		req = append(req, 1, 0, 8, 0, 3, 0, 0, 0)
		req[3], req[4] = byte(len(req)), byte(len(req)-5)
	}
	if mode == "tls-only" {
		req[len(req)-4] = 1
	}
	if mode == "bad-length" {
		req = req[:11]
		req[4] = 1
	}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	if mode != "bad-length" {
		reply := []byte{3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0}
		if mode != "hybrid" {
			reply[11], reply[15] = 3, 5
		}
		if err := expect(client, reply); err != nil {
			t.Fatal(err)
		}
	}
}
func requestMain(t *testing.T, s net.Conn, mode string) {
	t.Helper()
	req := make([]byte, 38)
	copy(req, "REDQ")
	req[4], req[8], req[12] = 2, 2, 22
	req[20], req[22], req[30], req[34] = 1, 1, 18, 9 // auth selection and mini header, no ticket bit
	if mode == "foreign" {
		req[16] = 1
	}
	if mode == "display" {
		req[20] = 2
	}
	if _, err := s.Write(req); err != nil {
		t.Fatal(err)
	}
	if mode == "main" {
		var reply [194]byte
		if _, err := io.ReadFull(s, reply[:]); err != nil {
			t.Fatal(err)
		}
		if string(reply[:4]) != "REDQ" || binary.LittleEndian.Uint32(reply[16:]) != 7 {
			t.Fatal("expected permission denied")
		}
	}
}

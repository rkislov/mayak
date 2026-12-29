package contracts_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/gateway"
)

func TestProbe(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	for _, tc := range []struct {
		name, protocol string
		ok             bool
	}{
		{"hybrid", "rdp", true}, {"tls-only", "rdp", false}, {"untrusted", "rdp", false},
		{"ticket", "spice", true}, {"overflow", "spice", false}, {"sasl-only", "spice", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan error, 1)
			go func() { done <- serve(ln, fixture.TLS, tc.protocol, tc.name) }()
			pool := roots
			if tc.name == "untrusted" {
				pool = x509.NewCertPool()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err = gateway.Probe(ctx, tc.protocol, ln.Addr().String(), pool)
			ln.Close()
			if serverErr := <-done; serverErr != nil {
				t.Fatal(serverErr)
			}
			if (err == nil) != tc.ok || ctx.Err() != nil {
				t.Fatalf("probe: %v", err)
			}
		})
	}
}

func serve(ln net.Listener, cfg *tls.Config, protocol, mode string) error {
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if protocol == "rdp" {
		want := []byte{3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}
		if err := expect(c, want); err != nil {
			return err
		}
		reply := []byte{3, 0, 0, 19, 14, 208, 0, 0, 1, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0}
		if mode == "tls-only" {
			reply[15] = 1
		}
		if _, err = c.Write(reply); err != nil || mode == "tls-only" {
			return err
		}
	}
	s := tls.Server(c, cfg)
	err = s.Handshake()
	if mode == "untrusted" && err != nil {
		return nil
	}
	if err != nil {
		return err
	}
	if protocol == "spice" {
		want := []byte("REDQ\x02\x00\x00\x00\x02\x00\x00\x00\x16\x00\x00\x00")
		want = append(want, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 18, 0, 0, 0, 3, 0, 0, 0)
		if err := expect(s, want); err != nil {
			return err
		}
		reply := make([]byte, 16+182)
		copy(reply, want[:12])
		reply[12] = 182
		reply[16+166] = 1
		reply[16+174] = 178
		reply[16+178] = 3
		if mode == "overflow" {
			binary.LittleEndian.PutUint32(reply[16+170:], ^uint32(0))
		}
		if mode == "sasl-only" {
			reply[16+178] = 5
		}
		if _, err = s.Write(reply); err != nil {
			return err
		}
	}
	var buf [1]byte
	if n, err := s.Read(buf[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected disconnect before authentication, got %d bytes, %v", n, err)
	}
	return nil
}
func expect(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("unexpected packet %x", got)
	}
	return nil
}

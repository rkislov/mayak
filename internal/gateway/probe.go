// Package gateway contains lab checks, independent of production access grants.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/rkislov/mayak/internal/gateway/rdp"
	"github.com/rkislov/mayak/internal/gateway/spice"
)

// Probe checks one explicitly specified lab target without sending credentials.
func Probe(ctx context.Context, protocol, address string, roots *x509.CertPool) error {
	if protocol != "rdp" && protocol != "spice" {
		return fmt.Errorf("unsupported protocol %q", protocol)
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("missing target host")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if protocol == "rdp" {
		if err := rdp.Negotiate(conn); err != nil {
			return fmt.Errorf("X.224: %w", err)
		}
	}
	secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	if protocol == "spice" {
		if err := spice.Link(secure); err != nil {
			return fmt.Errorf("main: %w", err)
		}
	}
	return nil
}

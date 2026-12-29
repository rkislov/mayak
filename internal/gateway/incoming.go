package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/rkislov/mayak/internal/gateway/rdp"
	"github.com/rkislov/mayak/internal/gateway/spice"
)

// Inspect takes ownership of one lab connection and closes it before login.
// Cancellation also interrupts a blocked protocol read.
func Inspect(ctx context.Context, c net.Conn, protocol string, cert tls.Certificate) error {
	defer c.Close()
	if protocol != "rdp" && protocol != "spice" {
		return errors.New("unsupported protocol")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if protocol == "rdp" {
		if err := rdp.Accept(c); err != nil {
			return err
		}
	}
	secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	if protocol == "spice" {
		return spice.InspectMain(secure)
	}
	return nil
}

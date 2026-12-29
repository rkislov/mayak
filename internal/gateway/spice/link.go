// Package spice implements a SPICE 2.2 main channel link over verified TLS.
package spice

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	authSelection = 1 << 0
	authTicket    = 1 << 1
	fixedReply    = 4 + 162 + 12 // error, ticket public key, capability counts and offset
)

// Link stops before authentication. It does not validate or use the ticket key.
func Link(c io.ReadWriter) error {
	le := binary.LittleEndian
	var req [16 + 18 + 4]byte
	copy(req[:], "REDQ")
	le.PutUint32(req[4:], 2)
	le.PutUint32(req[8:], 2)
	le.PutUint32(req[12:], 22)
	req[20] = 1 // MAIN, connection_id = channel_id = 0
	le.PutUint32(req[22:], 1)
	le.PutUint32(req[30:], 18)
	le.PutUint32(req[34:], authSelection|authTicket)
	if _, err := c.Write(req[:]); err != nil {
		return err
	}
	var h [16]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	n := le.Uint32(h[12:])
	if string(h[:4]) != "REDQ" || le.Uint32(h[4:]) != 2 || le.Uint32(h[8:]) != 2 || n < fixedReply || n > 65536 {
		return errors.New("invalid or unsupported SPICE link header")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if code := le.Uint32(b); code != 0 {
		return fmt.Errorf("SPICE link rejected, code %d", code)
	}
	common, channel, offset := le.Uint32(b[166:]), le.Uint32(b[170:]), le.Uint32(b[174:])
	if common == 0 || offset < fixedReply || offset > n || uint64(common)+uint64(channel) > uint64(n-offset)/4 {
		return errors.New("invalid SPICE capabilities")
	}
	if le.Uint32(b[offset:])&(authSelection|authTicket) != authSelection|authTicket {
		return errors.New("SPICE ticket selection unavailable")
	}
	return nil
}

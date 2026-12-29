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
	b, err := readLink(c, fixedReply)
	if err != nil {
		return err
	}
	if code := le.Uint32(b); code != 0 {
		return fmt.Errorf("SPICE link rejected, code %d", code)
	}
	return checkCaps(b, fixedReply, authSelection|authTicket)
}

func readLink(c io.Reader, minSize uint32) ([]byte, error) {
	le := binary.LittleEndian
	var h [16]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	n := le.Uint32(h[12:])
	if string(h[:4]) != "REDQ" || le.Uint32(h[4:]) != 2 || le.Uint32(h[8:]) != 2 || n < minSize || n > 65536 {
		return nil, errors.New("invalid or unsupported SPICE link header")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return b, nil
}

func checkCaps(b []byte, fixed int, required uint32) error {
	le := binary.LittleEndian
	counts := b[fixed-12 : fixed]
	common, channel, offset := le.Uint32(counts), le.Uint32(counts[4:]), le.Uint32(counts[8:])
	n := uint32(len(b))
	if common == 0 || offset < uint32(fixed) || offset > n || uint64(common)+uint64(channel) > uint64(n-offset)/4 {
		return errors.New("invalid SPICE capabilities")
	}
	if le.Uint32(b[offset:])&required != required {
		return errors.New("SPICE ticket selection unavailable")
	}
	return nil
}

// InspectMain checks the initial request over TLS, then explicitly refuses
// authentication. The lab listener has no grant or ticket.
func InspectMain(c io.ReadWriter) error {
	b, err := readLink(c, 18)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	if le.Uint32(b) != 0 || Channel(b[4]) != Main || b[5] != 0 {
		return errors.New("expected a fresh MAIN link")
	}
	if err := checkCaps(b, 18, authSelection); err != nil {
		return err
	}
	var reply [16 + fixedReply]byte
	copy(reply[:], "REDQ")
	le.PutUint32(reply[4:], 2)
	le.PutUint32(reply[8:], 2)
	le.PutUint32(reply[12:], fixedReply)
	le.PutUint32(reply[16:], 7) // SPICE_LINK_ERR_PERMISSION_DENIED
	_, err = c.Write(reply[:])
	return err
}

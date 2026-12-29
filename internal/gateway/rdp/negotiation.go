// Package rdp implements only the X.224 negotiation preceding TLS and CredSSP.
package rdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Negotiate advertises SSL | HYBRID per MS-RDPBCGR, but requires HYBRID.
func Negotiate(c io.ReadWriter) error {
	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}
	if _, err := c.Write(request); err != nil {
		return err
	}
	var b [19]byte
	if _, err := io.ReadFull(c, b[:11]); err != nil {
		return err
	}
	if b[0] != 3 || b[1] != 0 || binary.BigEndian.Uint16(b[2:]) != 19 || b[4] != 14 || b[5] != 0xd0 || b[6] != 0 || b[7] != 0 || b[10] != 0 {
		return errors.New("expected X.224 confirm with negotiation result")
	}
	if _, err := io.ReadFull(c, b[11:]); err != nil {
		return err
	}
	le := binary.LittleEndian
	if le.Uint16(b[13:]) != 8 {
		return errors.New("invalid RDP negotiation length")
	}
	result := le.Uint32(b[15:])
	if b[11] == 3 {
		return fmt.Errorf("RDP negotiation failed, code %d", result)
	}
	if b[11] != 2 || result != 2 {
		return errors.New("server did not select HYBRID, refusing fallback")
	}
	return nil
}

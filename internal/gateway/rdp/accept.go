package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Accept selects HYBRID for a lab client. The optional mstshash cookie is
// discarded, never logged or used to select an identity or destination.
func Accept(c io.ReadWriter) error {
	var header [11]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(header[2:4]))
	if header[0] != 3 || header[1] != 0 || n < 11 || n != 5+int(header[4]) || header[5] != 0xe0 || header[6] != 0 || header[7] != 0 || header[10] != 0 {
		return errors.New("invalid X.224 request")
	}
	data := make([]byte, n-11)
	if _, err := io.ReadFull(c, data); err != nil {
		return err
	}
	if bytes.HasPrefix(data, []byte("Cookie: mstshash=")) {
		_, rest, ok := bytes.Cut(data, []byte("\r\n"))
		if !ok {
			return errors.New("invalid RDP cookie")
		}
		data = rest
	}
	reply := []byte{3, 0, 0, 19, 14, 0xd0, header[8], header[9], 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0}
	if len(data) > 0 {
		if len(data) < 8 || data[0] != 1 || data[1]&^byte(8) != 0 || binary.LittleEndian.Uint16(data[2:]) != 8 {
			return errors.New("unsupported RDP negotiation request")
		}
		if data[1]&8 != 0 {
			if len(data) != 44 || !bytes.Equal(data[8:12], []byte{6, 0, 36, 0}) {
				return errors.New("invalid correlation info")
			}
		} else if len(data) != 8 {
			return errors.New("unexpected negotiation payload")
		}
	}
	if len(data) == 0 || binary.LittleEndian.Uint32(data[4:])&2 == 0 {
		reply[11], reply[15] = 3, 5 // RDP_NEG_FAILURE, HYBRID_REQUIRED_BY_SERVER
		if _, err := c.Write(reply); err != nil {
			return err
		}
		return errors.New("HYBRID required")
	}
	_, err := c.Write(reply)
	return err
}

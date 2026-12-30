package dbgate

import (
	"encoding/binary"
	"math"
)

type myStatement struct {
	sql   string
	count int
	types []uint16
}

func (m *mysqlWire) prepare(sql string) error {
	if len(m.stmts) >= maxPrepared || len(sql) >= 64<<10 {
		return m.reject(sql, 1461, "42000", "Prepared statement limit")
	}
	var stmt statement
	stage := "client"
	_, local, err := m.local(sql)
	if !local {
		stage = "prepare"
		stmt, err = parseStatement("mysql", m.login.Control, sql)
	}
	if err != nil {
		return m.failure(1142, "42000", m.refused("denied-prepare", sql, err).Error())
	}
	if err := m.command(stage, sql); err != nil {
		return m.failure(1142, "42000", err.Error())
	}
	m.last++
	m.stmts[m.last] = &myStatement{sql: sql, count: stmt.params}
	// No speculative execution for metadata. Send result column definitions
	// with COM_STMT_EXECUTE. Only parameter metadata is known at prepare.
	p := binary.LittleEndian.AppendUint32([]byte{0}, m.last)
	p = append(p, 0, 0, byte(stmt.params), 0, 0, 0, 0)
	if err = m.send(p); err != nil {
		return err
	}
	for range stmt.params {
		if err = m.column("?"); err != nil {
			return err
		}
	}
	if stmt.params != 0 {
		return m.eof(false)
	}
	return nil
}

func (m *mysqlWire) prepared(cmd byte, data []byte) error {
	if len(data) < 4 {
		return errProtocol
	}
	id := binary.LittleEndian.Uint32(data)
	if cmd == 25 { // COM_STMT_CLOSE has no reply.
		delete(m.stmts, id)
		return nil
	}
	s := m.stmts[id]
	if s == nil {
		return m.reject("", 1243, "HY000", "Unknown prepared statement")
	}
	if cmd == 26 {
		return m.localOK("RESET")
	}
	if len(data) < 9 || data[4] != 0 || binary.LittleEndian.Uint32(data[5:]) != 1 {
		return m.reject(s.sql, 1210, "HY000", "Unsupported statement parameters")
	}
	args, err := s.arguments(data[9:])
	if err != nil {
		return m.reject(s.sql, 1210, "HY000", "Invalid statement parameters")
	}
	return m.run(s.sql, args, true)
}

func (s *myStatement) arguments(data []byte) ([]any, error) {
	if s.count == 0 && len(data) == 0 {
		return nil, nil
	}
	size := (s.count + 7) / 8
	if s.count == 0 || len(data) < size+1 {
		return nil, errProtocol
	}
	nulls, bind := data[:size], data[size]
	data = data[size+1:]
	if bind == 1 {
		if len(data) < s.count*2 {
			return nil, errProtocol
		}
		s.types = make([]uint16, s.count)
		for i := range s.types {
			s.types[i] = binary.LittleEndian.Uint16(data)
			data = data[2:]
		}
	} else if bind != 0 || len(s.types) != s.count {
		return nil, errProtocol
	}
	args := make([]any, s.count)
	for i, typ := range s.types {
		if nulls[i/8]&(1<<(i%8)) != 0 || byte(typ) == 6 {
			continue
		}
		v, n := myValue(typ, data)
		if n == 0 {
			return nil, errUnsupported
		}
		data = data[n:]
		args[i] = v
	}
	if len(data) != 0 {
		return nil, errProtocol
	}
	return args, nil
}

func myValue(typ uint16, data []byte) (any, int) {
	le := binary.LittleEndian
	var n int
	switch byte(typ) {
	case 1:
		n = 1
	case 2, 13:
		n = 2
	case 3, 9:
		n = 4
	case 8:
		n = 8
	case 4:
		if len(data) >= 4 {
			return float64(math.Float32frombits(le.Uint32(data))), 4
		}
	case 5:
		if len(data) >= 8 {
			return math.Float64frombits(le.Uint64(data)), 8
		}
	case 0, 15, 246, 249, 250, 251, 252, 253, 254:
		if len(data) == 0 {
			return nil, 0
		}
		length, offset := uint64(data[0]), 1
		switch data[0] {
		case 251, 255:
			return nil, 0
		case 252:
			if len(data) < 3 {
				return nil, 0
			}
			length, offset = uint64(le.Uint16(data[1:])), 3
		case 253:
			if len(data) < 4 {
				return nil, 0
			}
			length, offset = uint64(le.Uint32(data)>>8), 4
		case 254:
			if len(data) < 9 {
				return nil, 0
			}
			length, offset = le.Uint64(data[1:]), 9
		}
		if length > uint64(len(data)-offset) {
			return nil, 0
		}
		end := offset + int(length)
		return string(data[offset:end]), end
	}
	if n == 0 || len(data) < n {
		return nil, 0
	}
	var b [8]byte
	copy(b[:], data[:n])
	v := le.Uint64(b[:])
	if typ&0x8000 != 0 {
		if v > math.MaxInt64 {
			return nil, 0
		}
		return int64(v), n
	}
	shift := 64 - n*8
	return int64(v<<shift) >> shift, n
}

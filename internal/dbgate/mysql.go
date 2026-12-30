package dbgate

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
)

// MySQL protocol 4.1. No compression, multiple statements/results, LOCAL
// INFILE, query attributes, optional metadata, cursors or change-user.
const (
	mySSL          = 0x800
	myProtocol41   = 0x200
	myConnectDB    = 0x8
	mySecure       = 0x8000
	myPlugin       = 0x80000
	myCapabilities = 1 | 4 | myConnectDB | myProtocol41 | mySSL | 0x2000 | mySecure | myPlugin
	myAuth         = "caching_sha2_password"
)

type mysqlWire struct {
	*nativeConn
	in          io.Reader
	out         io.Writer
	seq         byte
	last        uint32
	stmts       map[uint32]*myStatement
	selectLimit int
}

func (m *mysqlWire) read(limit int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(m.in, header[:]); err != nil {
		return nil, err
	}
	size := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if header[3] != m.seq || size < 1 || size > limit {
		return nil, errProtocol
	}
	m.seq++
	p := make([]byte, size)
	_, err := io.ReadFull(m.in, p)
	return p, err
}

func (m *mysqlWire) send(p []byte) error {
	length := len(p)
	if length >= 0xffffff {
		return errProtocol
	}
	header := []byte{byte(length), byte(length >> 8), byte(length >> 16), m.seq}
	m.seq++
	if _, err := m.out.Write(header); err != nil {
		return err
	}
	_, err := m.out.Write(p)
	return err
}

func (m *mysqlWire) failure(code uint16, state, message string) error {
	return m.send(append([]byte{0xff, byte(code), byte(code >> 8), '#'}, state+message...))
}

func (m *mysqlWire) reject(sql string, code uint16, state, message string) error {
	if err := m.command("denied", sql); err != nil {
		message = err.Error()
	}
	return m.failure(code, state, message)
}

func (m *mysqlWire) localOK(sql string) error {
	if err := m.command("client", sql); err != nil {
		return m.failure(1142, "42000", err.Error())
	}
	return m.ok(0)
}

func (m *mysqlWire) status() byte {
	if m.tx {
		return 3
	}
	return 2
}

func (m *mysqlWire) ok(affected int64) error {
	p := myLength([]byte{0}, uint64(max(affected, 0)))
	return m.send(append(p, 0, m.status(), 0, 0, 0))
}
func (m *mysqlWire) eof(truncated bool) error {
	warnings := byte(0)
	if truncated {
		warnings = 1
	}
	return m.send([]byte{0xfe, warnings, 0, m.status(), 0})
}

func (n *nativeConn) mysql() error {
	m := &mysqlWire{nativeConn: n, in: n.raw, out: n.raw, stmts: make(map[uint32]*myStatement)}
	if err := m.handshake(); err != nil {
		return err
	}
	if err := m.ok(0); err != nil {
		return err
	}
	for {
		m.seq = 0
		packet, err := m.read(wireLimit)
		if err != nil {
			return err
		}
		cmd, data := packet[0], packet[1:]
		switch cmd {
		case 1:
			return nil // COM_QUIT
		case 2: // COM_INIT_DB cannot retarget the session
			if string(data) != n.login.Database {
				err = m.reject("USE", 1044, "42000", "Database not allowed")
			} else {
				err = m.localOK("USE")
			}
		case 3:
			err = m.run(string(data), nil, false)
		case 14:
			err = m.localOK("PING")
		case 22:
			err = m.prepare(string(data))
		case 23, 25, 26:
			err = m.prepared(cmd, data)
		default:
			err = m.reject("", 1047, "08S01", "Unsupported command")
		}
		if err != nil {
			return err
		}
	}
}

func (m *mysqlWire) handshake() error {
	// The initial challenge advertises the standard authentication plugin.
	// Always request its full-auth exchange inside verified TLS. Never
	// validate a challenge response ourselves or offer RSA key exchange.
	salt := rand.Text()[:20]
	hello := []byte("\x0a8.0.36-Mayak\x00")
	hello = binary.LittleEndian.AppendUint32(hello, 1)
	hello = append(hello, salt[:8]...)
	hello = append(hello, 0)
	hello = binary.LittleEndian.AppendUint16(hello, myCapabilities&0xffff)
	hello = append(hello, 45, 2, 0)
	hello = binary.LittleEndian.AppendUint16(hello, myCapabilities>>16)
	hello = append(hello, 21)
	hello = append(hello, make([]byte, 10)...)
	hello = append(hello, salt[8:]+"\x00"+myAuth+"\x00"...)
	if err := m.send(hello); err != nil {
		return err
	}
	p, err := m.read(8192)
	if err != nil {
		return err
	}
	if len(p) != 32 || binary.LittleEndian.Uint32(p)&mySSL == 0 {
		m.failure(3159, "HY000", "TLS required")
		return errLogin
	}
	if err = m.secure(); err != nil {
		return err
	}
	m.in, m.out = m.reader, m.tls
	p, err = m.read(16384)
	if err != nil || len(p) < 32 {
		return errProtocol
	}
	flags := binary.LittleEndian.Uint32(p)
	const required = myProtocol41 | mySecure | mySSL | myPlugin | myConnectDB
	if flags&required != required {
		m.failure(1045, "28000", "Database and TLS required")
		return errLogin
	}
	user, rest, found := bytes.Cut(p[32:], []byte{0})
	if !found || len(rest) == 0 || len(rest) < 1+int(rest[0]) {
		return errProtocol
	}
	db, rest, found := bytes.Cut(rest[1+int(rest[0]):], []byte{0})
	if !found {
		return errProtocol
	}
	plugin, _, found := bytes.Cut(rest, []byte{0})
	if !found {
		return errProtocol
	}
	if string(plugin) != myAuth {
		if err = m.send([]byte("\xfe" + myAuth + "\x00" + salt + "\x00")); err != nil {
			return err
		}
		if _, err = m.read(256); err != nil {
			return err
		}
	}
	if err = m.send([]byte{1, 4}); err != nil {
		return err
	}
	code, err := m.read(4096)
	if err != nil {
		return err
	}
	defer clear(code)
	if code[len(code)-1] != 0 || m.authenticate(string(user), string(db), string(code[:len(code)-1])) != nil {
		m.failure(1045, "28000", "Access denied")
		return errLogin
	}
	return nil
}

func myLength(dst []byte, n uint64) []byte {
	switch {
	case n < 251:
		return append(dst, byte(n))
	case n < 1<<16:
		return binary.LittleEndian.AppendUint16(append(dst, 252), uint16(n))
	case n < 1<<24:
		return append(dst, 253, byte(n), byte(n>>8), byte(n>>16))
	default:
		return binary.LittleEndian.AppendUint64(append(dst, 254), n)
	}
}
func myText(dst []byte, s string) []byte {
	return append(myLength(dst, uint64(len(s))), s...)
}
func (m *mysqlWire) column(name string) error {
	// ColumnDefinition41. Both text and prepared result sets expose UTF-8
	// strings, with SQL NULL carried separately.
	p := []byte{3, 'd', 'e', 'f', 0, 0, 0}
	p = myText(p, name)
	return m.send(append(p, 0, 12, 45, 0, 0, 0, 32, 0, 0xfd, 0, 0, 0, 0, 0))
}

func (m *mysqlWire) local(sql string) (Result, bool, error) {
	var r Result
	// These exact driver probes describe this endpoint, never the target.
	upper := strings.ToUpper(strings.TrimSpace(sql))
	// Connector/J uses this session setting for Statement.setMaxRows.
	// Limit the already bounded response, never send a SET to the target.
	if value, ok := strings.CutPrefix(upper, "SET SQL_SELECT_LIMIT="); ok {
		if value == "DEFAULT" {
			m.selectLimit = 0
		} else {
			n, err := strconv.ParseUint(value, 10, 31)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != value {
				return r, false, nil
			}
			m.selectLimit = min(int(n), maxRows)
		}
		return r, true, nil
	}
	switch upper {
	case "SELECT @@MAX_ALLOWED_PACKET":
		v := "2097152"
		r.Columns, r.Rows = []string{"@@max_allowed_packet"}, [][]*string{{&v}}
	case "SELECT @@VERSION_COMMENT LIMIT 1":
		v := "Mayak"
		r.Columns, r.Rows = []string{"@@version_comment"}, [][]*string{{&v}}
	case "SET NAMES UTF8MB4", "SET NAMES UTF8", "SET CHARACTER_SET_RESULTS = NULL":
		return r, true, nil
	case "SET AUTOCOMMIT=1", "SET AUTOCOMMIT = 1":
		if m.tx {
			return r, true, errors.New("Explicit COMMIT or ROLLBACK required")
		}
	default:
		r, metadata := myClientVariables(sql)
		return r, metadata, nil
	}
	return r, true, nil
}

func (m *mysqlWire) run(sql string, args []any, prepared bool) error {
	r, local, err := m.local(sql)
	if err != nil {
		return m.reject(sql, 1142, "42000", err.Error())
	}
	if local {
		err = m.command("client", sql)
	} else {
		r, err = m.query(sql, args...)
	}
	if err != nil {
		if errors.Is(err, ErrClosed) {
			m.failure(2013, "HY000", err.Error())
			return err
		}
		return m.failure(1142, "42000", err.Error())
	}
	// JDBC statement row limits must not cut a catalog page short.
	if !local && r.Tag != metadataTag && m.selectLimit > 0 && len(r.Rows) > m.selectLimit {
		r.Rows = r.Rows[:m.selectLimit]
		r.Truncated = true
	}
	if len(r.Columns) == 0 {
		return m.ok(r.Affected)
	}
	if err = m.send(myLength(nil, uint64(len(r.Columns)))); err != nil {
		return err
	}
	for _, name := range r.Columns {
		if err = m.column(name); err != nil {
			return err
		}
	}
	if err = m.eof(false); err != nil {
		return err
	}
	for _, row := range r.Rows {
		if len(row) != len(r.Columns) {
			return errProtocol
		}
		var data []byte
		if prepared {
			data = make([]byte, 1+(len(row)+9)/8)
		}
		for i, v := range row {
			if v != nil {
				data = myText(data, *v)
			} else if prepared {
				data[1+(i+2)/8] |= 1 << ((i + 2) % 8)
			} else {
				data = append(data, 0xfb)
			}
		}
		if err = m.send(data); err != nil {
			return err
		}
	}
	return m.eof(r.Truncated)
}

// Connector/J reads a list of system variables on connection. Answer from
// fixed endpoint metadata only. Never pass comments or variable expressions
// through to the managed database.
func myClientVariables(sql string) (Result, bool) {
	if len(sql) > 4096 || !strings.HasPrefix(sql, "/* mysql-connector-j-") {
		return Result{}, false
	}
	comment, query, ok := strings.Cut(sql, "*/")
	if !ok || len(comment) > 180 || strings.ContainsAny(comment, ";\x00\n\r") {
		return Result{}, false
	}
	list, ok := strings.CutPrefix(strings.TrimSpace(query), "SELECT ")
	if !ok {
		return Result{}, false
	}
	values := map[string]string{
		"auto_increment_increment": "1",
		"character_set_client":     "utf8mb4", "character_set_connection": "utf8mb4",
		"character_set_server": "utf8mb4", "character_set_results": "utf8mb4",
		"collation_server": "utf8mb4_general_ci", "collation_connection": "utf8mb4_general_ci",
		"init_connect": "", "license": "Apache-2.0", "interactive_timeout": "28800", "wait_timeout": "28800",
		"lower_case_table_names": "0", "max_allowed_packet": "2097152", "net_write_timeout": "60",
		"performance_schema": "0", "sql_mode": "STRICT_TRANS_TABLES", "system_time_zone": "UTC",
		"time_zone": "SYSTEM", "transaction_isolation": "REPEATABLE-READ",
	}
	var result Result
	var row []*string
	for _, expr := range strings.Split(list, ",") {
		f := strings.Fields(expr)
		if len(f) != 3 || f[1] != "AS" || (f[0] != "@@"+f[2] && f[0] != "@@session."+f[2]) {
			return Result{}, false
		}
		v, ok := values[f[2]]
		if !ok || len(row) >= len(values) {
			return Result{}, false
		}
		result.Columns = append(result.Columns, f[2])
		row = append(row, &v)
	}
	result.Rows = [][]*string{row}
	return result, true
}

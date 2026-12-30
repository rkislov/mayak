package dbgate

import (
	"context"
	"errors"
	"fmt"
	"strings"

	pg "github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

type pgStatement struct {
	sql     string
	params  []uint32
	columns []string
}

// PgJDBC configures its connection using these exact setup requests before
// its first query. They apply only to this endpoint. Never forward a SET.
func pgClientSetup(sql string) bool {
	if sql == "SET extra_float_digits = 3" {
		return true
	}
	name, prefix := strings.CutPrefix(sql, "SET application_name = '")
	name, closed := strings.CutSuffix(name, "'")
	return prefix && closed && len(name) <= 256 && !strings.ContainsAny(name, "'\\;\x00\r\n")
}

type pgPortal struct {
	stmt    *pgStatement
	args    []any
	formats []int16
	result  *Result
	offset  int
}

type pgWire struct {
	*nativeConn
	*pg.Backend
	statements map[string]*pgStatement
	portals    map[string]pgPortal
	types      *pgtype.Map
}

func (n *nativeConn) postgres() error {
	b := pg.NewBackend(n.raw, n.raw)
	first, err := b.ReceiveStartupMessage()
	if err != nil {
		return errProtocol
	}
	if _, ok := first.(*pg.GSSEncRequest); ok {
		if _, err = n.raw.Write([]byte("N")); err != nil {
			return err
		}
		first, err = b.ReceiveStartupMessage()
		if err != nil {
			return errProtocol
		}
	}
	if _, ok := first.(*pg.SSLRequest); !ok {
		b.Send(&pg.ErrorResponse{Severity: "FATAL", Code: "28000", Message: "TLS required"})
		b.Flush()
		return errLogin
	}
	if _, err = n.raw.Write([]byte("S")); err != nil {
		return err
	}
	if err = n.secure(); err != nil {
		return err
	}
	b = pg.NewBackend(n.reader, n.tls)
	b.SetMaxBodyLen(4096)
	message, err := b.ReceiveStartupMessage()
	start, ok := message.(*pg.StartupMessage)
	if !ok || err != nil {
		return errProtocol
	}
	params := start.Parameters
	if params["replication"] != "" || params["options"] != "" {
		b.Send(&pg.ErrorResponse{Severity: "FATAL", Code: "0A000", Message: "Unsupported startup options"})
		b.Flush()
		return errUnsupported
	}
	b.Send(&pg.AuthenticationCleartextPassword{})
	if err = b.Flush(); err != nil {
		return err
	}
	message, err = b.Receive()
	password, ok := message.(*pg.PasswordMessage)
	if err != nil || !ok || n.authenticate(params["user"], params["database"], password.Password) != nil {
		b.Send(&pg.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "Access denied"})
		b.Flush()
		return errLogin
	}
	b.SetMaxBodyLen(wireLimit)
	b.Send(&pg.AuthenticationOk{})
	for k, v := range map[string]string{
		"client_encoding": "UTF8", "server_encoding": "UTF8", "server_version": "16.0", "standard_conforming_strings": "on",
		"DateStyle": "ISO, MDY", "TimeZone": "UTC", "integer_datetimes": "on",
	} {
		b.Send(&pg.ParameterStatus{Name: k, Value: v})
	}
	p := pgWire{n, b, make(map[string]*pgStatement), make(map[string]pgPortal), pgtype.NewMap()}
	p.ready()
	if err = b.Flush(); err != nil {
		return err
	}
	failed := false
	for {
		msg, err := b.Receive()
		if err != nil {
			return errProtocol
		}
		switch m := msg.(type) {
		case *pg.Terminate:
			return nil
		case *pg.Sync:
			failed = false
			p.ready()
		case *pg.Flush:
		default:
			if failed {
				continue
			} // Extended-query errors discard through Sync.
			if q, ok := m.(*pg.Query); ok {
				delete(p.statements, "")
				delete(p.portals, "")
				if strings.TrimSpace(q.String) == "" {
					p.Send(&pg.EmptyQueryResponse{})
				} else if err = p.run(pgPortal{stmt: &pgStatement{sql: q.String}}, nil); err != nil {
					p.problem(err)
					if errors.Is(err, ErrClosed) {
						b.Flush()
						return err
					}
				}
				p.ready()
			} else if err = p.extended(msg); err != nil {
				if errors.Is(err, errUnsupported) {
					var sql string
					if bind, ok := msg.(*pg.Bind); ok && p.statements[bind.PreparedStatement] != nil {
						sql = p.statements[bind.PreparedStatement].sql
					}
					err = p.denied(sql, err)
				}
				p.problem(err)
				if errors.Is(err, ErrClosed) {
					b.Flush()
					return err
				}
				failed = true
			}
		}
		if err = b.Flush(); err != nil {
			return err
		}
	}
}

func (p *pgWire) ready() {
	status := byte('I')
	if p.tx {
		status = 'T'
	} else {
		clear(p.portals)
	}
	p.Send(&pg.ReadyForQuery{TxStatus: status})
}

func (p *pgWire) problem(err error) {
	p.Send(&pg.ErrorResponse{Severity: "ERROR", Code: "42000", Message: err.Error()})
}

func (p *pgWire) describe(columns []string, formats []int16) {
	if len(columns) == 0 {
		p.Send(&pg.NoData{})
		return
	}
	fields := make([]pg.FieldDescription, len(columns))
	for i, name := range columns {
		fields[i] = pg.FieldDescription{Name: []byte(name), DataTypeOID: pgtype.TextOID, DataTypeSize: -1, TypeModifier: -1, Format: pgFormat(formats, i)}
	}
	p.Send(&pg.RowDescription{Fields: fields})
}

func (p *pgWire) run(portal pgPortal, exec *pg.Execute) error {
	if len(portal.args) == 0 && pgClientSetup(portal.stmt.sql) {
		if err := p.command("client", portal.stmt.sql); err != nil {
			return err
		}
		p.Send(&pg.CommandComplete{CommandTag: []byte("SET")})
		return nil
	}
	if portal.result == nil {
		r, err := p.query(portal.stmt.sql, portal.args...)
		if err != nil {
			return err
		}
		portal.result = &r
	}
	r := portal.result
	if exec == nil && len(r.Columns) > 0 {
		p.describe(r.Columns, nil)
	}
	// JDBC may provide a fetch size even for startup messages. Page only
	// the bounded result already returned by Query, never re-run the SQL.
	end := len(r.Rows)
	if exec != nil && exec.MaxRows > 0 && exec.MaxRows < uint32(end-portal.offset) {
		end = portal.offset + int(exec.MaxRows)
	}
	for _, row := range r.Rows[portal.offset:end] {
		values := make([][]byte, len(row))
		for i, value := range row {
			if value != nil {
				values[i] = []byte(*value)
			}
		}
		p.Send(&pg.DataRow{Values: values})
	}
	if end < len(r.Rows) {
		portal.offset = end
		p.portals[exec.Portal] = portal
		p.Send(&pg.PortalSuspended{})
		return nil
	}
	if r.Truncated {
		p.Send(&pg.NoticeResponse{Severity: "WARNING", Code: "01000", Message: "Result truncated"})
	}
	tag := r.Tag
	switch tag {
	case "", "SELECT", metadataTag:
		tag = fmt.Sprintf("SELECT %d", len(r.Rows))
	case "INSERT":
		tag = fmt.Sprintf("INSERT 0 %d", r.Affected)
	case "UPDATE", "DELETE":
		tag = fmt.Sprintf("%s %d", tag, r.Affected)
	}
	p.Send(&pg.CommandComplete{CommandTag: []byte(tag)})
	return nil
}

type pgDescriber interface {
	Describe(context.Context, string) ([]uint32, []string, error)
}

func (p *pgWire) extended(msg pg.FrontendMessage) error {
	switch m := msg.(type) {
	case *pg.Parse:
		if len(m.Name) > 128 || len(m.ParameterOIDs) > maxParams ||
			(m.Name != "" && p.statements[m.Name] != nil) ||
			(len(p.statements) >= maxPrepared && p.statements[m.Name] == nil) {
			return p.denied(m.Query, errPolicy)
		}
		if len(m.ParameterOIDs) == 0 && pgClientSetup(m.Query) {
			// This exact driver SET stays local even in the extended protocol.
			if err := p.command("client", m.Query); err != nil {
				return err
			}
			p.statements[m.Name] = &pgStatement{sql: m.Query}
			p.Send(&pg.ParseComplete{})
			return nil
		}
		if err := Check("postgres", p.login.Control, m.Query); err != nil {
			return p.refused("denied-prepare", m.Query, err)
		}
		if err := p.command("prepare", m.Query); err != nil {
			return err
		}
		s := &pgStatement{sql: m.Query, params: m.ParameterOIDs}
		if d, ok := p.session.(pgDescriber); ok {
			ids, cols, err := d.Describe(p.ctx, m.Query)
			if err != nil {
				if !errors.Is(err, errSize) && !IsDenied(err) {
					p.tx = false // Failed target Parse rolls back the transaction.
				}
				return err
			}
			if len(ids) > maxParams || len(m.ParameterOIDs) > len(ids) {
				return errUnsupported
			}
			// A client may supply a binary type even when the target would
			// infer text, e.g. JDBC setInt for SELECT $1. Decode using the
			// explicit wire type before binding the resulting text.
			for i, oid := range m.ParameterOIDs {
				if oid != 0 {
					ids[i] = oid
				}
			}
			s.params, s.columns = ids, cols
		}
		p.statements[m.Name] = s
		p.Send(&pg.ParseComplete{})
	case *pg.Describe:
		switch m.ObjectType {
		case 'S':
			s := p.statements[m.Name]
			if s == nil {
				return errUnsupported
			}
			p.Send(&pg.ParameterDescription{ParameterOIDs: s.params})
			p.describe(s.columns, nil)
		case 'P':
			portal, ok := p.portals[m.Name]
			if !ok {
				return errUnsupported
			}
			p.describe(portal.stmt.columns, portal.formats)
		default:
			return errUnsupported
		}
	case *pg.Bind:
		return p.bind(m)
	case *pg.Execute:
		portal, ok := p.portals[m.Portal]
		if !ok {
			return errUnsupported
		}
		delete(p.portals, m.Portal)
		return p.run(portal, m)
	case *pg.Close:
		switch m.ObjectType {
		case 'S':
			s := p.statements[m.Name]
			for key, v := range p.portals {
				if v.stmt == s {
					delete(p.portals, key)
				}
			}
			delete(p.statements, m.Name)
		case 'P':
			delete(p.portals, m.Name)
		default:
			return errUnsupported
		}
		p.Send(&pg.CloseComplete{})
	default:
		return errUnsupported
	}
	return nil
}

func pgFormats(codes []int16, count int) bool {
	if len(codes) > 1 && len(codes) != count {
		return false
	}
	for _, v := range codes {
		if v != 0 && v != 1 {
			return false
		}
	}
	return true
}
func pgFormat(codes []int16, i int) int16 {
	if len(codes) == 0 {
		return 0
	}
	if len(codes) == 1 {
		return codes[0]
	}
	return codes[i]
}

func (p *pgWire) bind(m *pg.Bind) error {
	s := p.statements[m.PreparedStatement]
	name := m.DestinationPortal
	_, inUse := p.portals[name]
	if s == nil || len(name) > 128 || (name != "" && inUse) || (!inUse && len(p.portals) >= 4) ||
		len(m.Parameters) > maxParams || !pgFormats(m.ParameterFormatCodes, len(m.Parameters)) ||
		!pgFormats(m.ResultFormatCodes, len(s.columns)) {
		return errUnsupported
	}
	args := make([]any, len(m.Parameters))
	for i, b := range m.Parameters {
		if b == nil {
			continue
		}
		if pgFormat(m.ParameterFormatCodes, i) == 1 {
			// The managed session binds text values using server-inferred types.
			if i >= len(s.params) {
				return errUnsupported
			}
			oid := s.params[i]
			var value any
			if err := p.types.Scan(oid, pgtype.BinaryFormatCode, b, &value); err != nil {
				return errUnsupported
			}
			encoded, err := p.types.Encode(oid, pgtype.TextFormatCode, value, nil)
			if err != nil {
				return errUnsupported
			}
			b = encoded
		}
		args[i] = string(b)
	}
	p.portals[name] = pgPortal{stmt: s, args: args, formats: m.ResultFormatCodes}
	p.Send(&pg.BindComplete{})
	return nil
}

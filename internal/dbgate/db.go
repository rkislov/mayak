package dbgate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rkislov/mayak/internal/target"
)

const (
	connectTimeout = 10 * time.Second
	queryTimeout   = 20 * time.Second
	maxColumns     = 128
	maxData        = 1 << 20
	maxWireRead    = 8 << 20
)

var (
	// ErrClosed means the caller must discard this session. A lost COMMIT
	// response is not evidence that the server rolled back.
	ErrClosed  = errors.New("сеанс базы данных закрыт")
	errConnect = errors.New("не удалось подключиться к базе по TLS. Проверьте адрес, CA и учётную запись")
	errQuery   = errors.New("СУБД отклонила запрос. Проверьте типы, имена объектов и права доступа")
	errAborted = fmt.Errorf("%w. Проверьте результат перед повтором", ErrClosed)
	errSize    = errors.New("превышен допустимый размер ответа базы данных")
)

// Bound reads below the driver's packet reassembly as well as limiting the
// returned result. A single BLOB may exceed the display limit by many packets.
type boundedConn struct {
	net.Conn
	left atomic.Int64
}

func (c *boundedConn) Read(p []byte) (int, error) {
	left := c.left.Load()
	if left <= 0 {
		return 0, errSize
	}
	n, err := c.Conn.Read(p[:min(int64(len(p)), left)])
	c.left.Add(-int64(n))
	return n, err
}

type dbSession struct {
	mu       sync.Mutex
	closed   atomic.Bool
	wire     *boundedConn
	pg       *pgconn.PgConn
	db       *sql.DB
	my       *sql.Conn
	control  bool
	protocol string
	database string
	tx       bool
}

func dialBounded(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errConnect
	}
	c, err := (&net.Dialer{Timeout: connectTimeout}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	wire := &boundedConn{Conn: c}
	wire.left.Store(maxWireRead)
	return wire, nil
}

func Open(ctx context.Context, t Target) (Session, error) {
	host, port, err := net.SplitHostPort(t.Address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || !filepath.IsAbs(t.CA) ||
		(host != "localhost" && !target.DNSName(host) && net.ParseIP(host) == nil) ||
		t.User == "" || t.Database == "" || len(t.Secret) == 0 || strings.ContainsAny(t.User+t.Database, "\x00\r\n") {
		return nil, errConnect
	}
	ca, err := os.ReadFile(t.CA)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errConnect
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: host}
	s := &dbSession{protocol: t.Protocol, database: t.Database, control: t.Control}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	switch t.Protocol {
	case "postgres":
		var c *pgconn.Config
		c, err = postgresConfig(t, uint16(n), cfg)
		if err == nil {
			// pgconn may dial a separate TLS transport for CancelRequest.
			// Only the primary, fully established connection owns the session.
			c.DialFunc = dialBounded
			s.pg, err = pgconn.ConnectConfig(ctx, c)
			c.Password = ""
			if err == nil {
				if secure, ok := s.pg.Conn().(*tls.Conn); ok {
					s.wire, _ = secure.NetConn().(*boundedConn)
				}
				if s.wire == nil {
					err = errConnect
				}
			}
		}
	case "mysql":
		err = s.openMySQL(ctx, t, cfg)
	default:
		return nil, errConnect
	}
	if err != nil || ctx.Err() != nil {
		s.Close()
		return nil, errConnect
	}
	return s, nil
}

func postgresConfig(t Target, port uint16, tlsConfig *tls.Config) (*pgconn.Config, error) {
	// pgconn requires ParseConfig to initialize its protocol machinery.
	// Never parse user input or inherit libpq service, password or TLS files.
	// PGSERVICE triggers a file read solely by its presence, so fail closed.
	if os.Getenv("PGSERVICE") != "" {
		return nil, errConnect
	}
	cfg, err := pgconn.ParseConfig("host=localhost port=5432 database=postgres user=placeholder password=placeholder " +
		"servicefile='' passfile='' sslmode=verify-full sslkey='' sslcert='' sslrootcert='' sslnegotiation=postgres " +
		"target_session_attrs=any connect_timeout=10 channel_binding=prefer require_auth=scram-sha-256,md5,password " +
		"min_protocol_version=3.0 max_protocol_version=3.0")
	if err != nil {
		return nil, errConnect
	}
	cfg.Host, cfg.Port, cfg.Database = tlsConfig.ServerName, port, t.Database
	cfg.User, cfg.Password = t.User, string(t.Secret)
	cfg.TLSConfig, cfg.Fallbacks = tlsConfig, nil
	cfg.MaxProtocolMessageBodyLen = 2 << 20
	cfg.RuntimeParams = map[string]string{
		"client_encoding": "UTF8", "standard_conforming_strings": "on",
		"search_path": "pg_catalog,public", "default_transaction_read_only": "on",
		"statement_timeout": "20000", "idle_in_transaction_session_timeout": "120000",
	}
	return cfg, nil
}

func (s *dbSession) openMySQL(ctx context.Context, t Target, tlsConfig *tls.Config) error {
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName = "tcp", t.Address, t.Database
	cfg.User, cfg.Passwd = t.User, string(t.Secret)
	cfg.TLS = tlsConfig
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialBounded(ctx, network, addr)
		if err == nil {
			s.wire = c.(*boundedConn)
		}
		return c, err
	}
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = connectTimeout, queryTimeout, queryTimeout
	cfg.MaxAllowedPacket = 2 << 20
	cfg.Logger = log.New(io.Discard, "", 0)
	cfg.Params = map[string]string{"autocommit": "1", "completion_type": "0"}
	if err := cfg.Apply(mysql.Charset("utf8mb4", "")); err != nil {
		return err
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return err
	}
	s.db = sql.OpenDB(connector)
	s.db.SetMaxOpenConns(1)
	s.db.SetMaxIdleConns(0)
	// All operations use this pinned connection. No query retries on an
	// unrelated connection and no session reuse across visitors.
	s.my, err = s.db.Conn(ctx)
	if err != nil {
		return err
	}
	_, err = s.my.ExecContext(ctx, "SET SESSION TRANSACTION READ ONLY")
	return err
}

func (s *dbSession) Close() {
	if s.closed.Swap(true) {
		return
	}
	// Abort any in-flight call immediately. Disconnecting also rolls back
	// an outstanding transaction. Never wait here for the query mutex.
	if s.wire != nil {
		s.wire.Close()
	}
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pg != nil {
			s.pg.Close(context.Background())
			s.pg = nil
		}
		if s.my != nil {
			s.my.Close()
			s.my = nil
		}
		if s.db != nil {
			s.db.Close()
			s.db = nil
		}
	}()
}

func (s *dbSession) Query(ctx context.Context, text string, args ...any) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return Result{}, ErrClosed
	}
	r := Result{Transaction: s.tx}
	q, err := parseStatement(s.protocol, s.control, text)
	if err != nil {
		return r, err
	}
	if len(args) != q.params {
		return r, errParams
	}
	values, err := textArgs(args)
	if err != nil {
		return r, err
	}
	if err := CheckAccess(q.tag, s.control, s.tx, false); err != nil {
		return r, err
	}
	switch q.tag {
	case "SHOW":
		if s.my != nil {
			// The parser allows only SHOW TABLES on MySQL. Keep its discovery
			// policy identical to the SQL editor and private JDBC navigator.
			q.text = "SELECT DISTINCT TABLE_NAME FROM information_schema.COLUMNS WHERE " + myReadable + " ORDER BY TABLE_NAME"
		}
	case "BEGIN":
		q.text = "START TRANSACTION READ ONLY"
		if s.control {
			q.text = "START TRANSACTION READ WRITE"
		}
	}
	r, err = s.run(ctx, q, args, values)
	if err == nil && s.my != nil && q.tag == "SHOW" && len(r.Columns) == 1 {
		r.Columns[0] = "Tables_in_" + s.database
	}
	return r, err
}

func textArgs(args []any) ([][]byte, error) {
	total := 0
	values := make([][]byte, len(args))
	for i, arg := range args {
		switch v := arg.(type) {
		case nil:
		case []byte:
			values[i] = v
		case string:
			if len(v) > maxData {
				return nil, errParams
			}
			values[i] = []byte(v)
		case int:
			values[i] = []byte(strconv.Itoa(v))
		case int64:
			values[i] = strconv.AppendInt(nil, v, 10)
		case float64:
			values[i] = strconv.AppendFloat(nil, v, 'g', -1, 64)
		case bool:
			values[i] = strconv.AppendBool(nil, v)
		default:
			return nil, errParams
		}
		total += len(values[i])
		if total > maxData {
			return nil, errParams
		}
	}
	return values, nil
}

func (s *dbSession) run(ctx context.Context, q statement, args []any, values [][]byte) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	s.wire.left.Store(maxWireRead)
	var r Result
	var err error
	if s.pg != nil {
		r, err = s.postgres(ctx, q, values)
	} else {
		r, err = s.mysql(ctx, q, args)
	}
	if err != nil || ctx.Err() != nil || s.closed.Load() {
		return Result{}, s.failed(ctx, err)
	}
	switch q.tag {
	case "BEGIN":
		s.tx = true
	case "COMMIT", "ROLLBACK":
		s.tx = false
	}
	r.Tag, r.Transaction = q.tag, s.tx
	return r, nil
}

// Do not leak driver error strings (they can contain SQL, data or credentials).
// After an ordinary SQL error, explicitly roll back before accepting more work.
// With uncertain protocol state, in particular on a lost COMMIT response, do
// not retry any statement or promise a rollback.
func (s *dbSession) failed(ctx context.Context, err error) error {
	var pe *pgconn.PgError
	var me *mysql.MySQLError
	wasTx := s.tx
	s.tx = false
	if s.closed.Load() || ctx.Err() != nil || s.pg != nil && s.pg.IsClosed() ||
		!(errors.As(err, &pe) || errors.As(err, &me)) {
		s.Close()
		return errAborted
	}
	if wasTx {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if s.pg != nil {
			_, err = s.pg.ExecParams(cleanup, "ROLLBACK", nil, nil, nil, nil).Close()
		} else {
			_, err = s.my.ExecContext(cleanup, "ROLLBACK")
		}
		if err != nil {
			s.Close()
			return errAborted
		}
		return errors.New("СУБД отклонила запрос, транзакция отменена")
	}
	return errQuery
}

func addRow(r *Result, row [][]byte, remaining *int) {
	if r.Truncated || len(r.Rows) >= maxRows {
		r.Truncated = true
		return
	}
	for _, v := range row {
		*remaining -= len(v) + 8
		if *remaining < 0 {
			r.Truncated = true
			return
		}
	}
	out := make([]*string, len(row))
	for i, v := range row {
		if v != nil {
			value := string(v)
			if !utf8.Valid(v) || strings.IndexByte(value, 0) >= 0 {
				value = "[binary]"
			}
			out[i] = &value
		}
	}
	r.Rows = append(r.Rows, out)
}

func (s *dbSession) postgres(ctx context.Context, q statement, args [][]byte) (Result, error) {
	var r Result
	rr := s.pg.ExecParams(ctx, q.text, args, nil, nil, nil)
	fields := rr.FieldDescriptions()
	if len(fields) > maxColumns {
		s.Close()
		rr.Close()
		return r, errSize
	}
	for _, f := range fields {
		r.Columns = append(r.Columns, f.Name)
	}
	remaining := maxData
	for rr.NextRow() {
		addRow(&r, rr.Values(), &remaining)
	}
	tag, err := rr.Close()
	if Writes(q.tag) {
		r.Affected = tag.RowsAffected()
	}
	return r, err
}

func (s *dbSession) mysql(ctx context.Context, q statement, args []any) (Result, error) {
	var r Result
	if q.tag != "SELECT" && q.tag != "SHOW" {
		v, err := s.my.ExecContext(ctx, q.text, args...)
		if err == nil && Writes(q.tag) {
			r.Affected, err = v.RowsAffected()
		}
		return r, err
	}
	rows, err := s.my.QueryContext(ctx, q.text, args...)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	r.Columns, err = rows.Columns()
	if err != nil || len(r.Columns) > maxColumns {
		s.Close()
		return r, errSize
	}
	values := make([][]byte, len(r.Columns))
	dst := make([]any, len(values))
	for i := range values {
		dst[i] = &values[i]
	}
	remaining := maxData
	for rows.Next() {
		if err := rows.Scan(dst...); err != nil {
			return r, err
		}
		addRow(&r, values, &remaining)
	}
	return r, rows.Err()
}

// Describe supplies PostgreSQL extended clients with parameter OIDs and column
// names without executing their SQL. Execution still goes through Query.
func (s *dbSession) Describe(ctx context.Context, text string) ([]uint32, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || s.pg == nil {
		return nil, nil, ErrClosed
	}
	q, err := parseStatement(s.protocol, s.control, text)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	s.wire.left.Store(maxWireRead)
	desc, err := s.pg.Prepare(ctx, "", q.text, nil)
	if err != nil || ctx.Err() != nil {
		return nil, nil, s.failed(ctx, err)
	}
	if len(desc.Fields) > maxColumns {
		return nil, nil, errSize
	}
	names := make([]string, len(desc.Fields))
	for i, f := range desc.Fields {
		names[i] = f.Name
	}
	return desc.ParamOIDs, names, nil
}

func (s *dbSession) Tables(ctx context.Context) ([]Table, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, ErrClosed
	}
	text := `SELECT table_schema, table_name,
		CASE table_type WHEN 'VIEW' THEN 'view' ELSE 'table' END
		FROM information_schema.tables t
		WHERE table_schema = DATABASE() AND table_type IN ('BASE TABLE','VIEW')
		  AND EXISTS (SELECT 1 FROM information_schema.COLUMNS r WHERE ` + myReadable + ` AND r.TABLE_NAME=t.TABLE_NAME)
		ORDER BY 1, 2 LIMIT 500`
	if s.pg != nil {
		// information_schema.tables omits materialized views. Unlike that
		// schema pg_class needs explicit privilege checks for the current role.
		text = `SELECT n.nspname, c.relname,
			CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized' ELSE 'table' END,
			CASE WHEN pg_catalog.pg_table_is_visible(c.oid) THEN '1' ELSE '0' END
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r','p','f','v','m')
			  AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
			  AND pg_catalog.has_schema_privilege(n.oid, 'USAGE')
			  AND pg_catalog.has_table_privilege(c.oid, 'SELECT')
			ORDER BY 1, 2 LIMIT 500`
	}
	result, err := s.run(ctx, statement{tag: "SELECT", text: text}, nil, nil)
	if err != nil {
		return nil, err
	}
	tables := make([]Table, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row) >= 3 && row[0] != nil && row[1] != nil && row[2] != nil {
			tables = append(tables, Table{Schema: *row[0], Name: *row[1], Kind: *row[2], Shadowed: s.pg != nil && (len(row) != 4 || row[3] == nil || *row[3] != "1")})
		}
	}
	return tables, nil
}

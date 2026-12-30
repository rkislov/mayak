package dbgate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

type nativeFixture struct {
	addr                            string
	cert                            []byte
	cfg                             *tls.Config
	done                            chan error
	opened, closed, queries, denied atomic.Int32
	described                       atomic.Int32
	started                         chan struct{}
}

func (f *nativeFixture) Close()                                  { f.closed.Add(1) }
func (f *nativeFixture) Tables(context.Context) ([]Table, error) { return nil, errUnsupported }
func (f *nativeFixture) Describe(_ context.Context, s string) ([]uint32, []string, error) {
	f.described.Add(1)
	var oids []uint32
	if strings.Contains(s, "$1") {
		oids = []uint32{23}
	}
	return oids, []string{"answer", "missing"}, nil
}
func (f *nativeFixture) Query(ctx context.Context, s string, args ...any) (Result, error) {
	f.queries.Add(1)
	if s == "BEGIN" {
		return Result{Tag: "BEGIN", Transaction: true}, nil
	}
	if s == "SELECT 99" {
		close(f.started)
		<-ctx.Done()
		return Result{}, ctx.Err()
	}
	v := "42"
	if len(args) > 0 {
		v = fmt.Sprint(args[0])
	}
	return Result{Tag: "SELECT", Columns: []string{"answer", "missing"}, Rows: [][]*string{{&v, nil}}}, nil
}
func newNativeFixture(t *testing.T, protocol string) *nativeFixture {
	return newNativeWithCommand(t, protocol, nil)
}

func newNativeWithCommand(t *testing.T, protocol string, command func(string, string) error) *nativeFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"proxy.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert.Subject.CommonName = "proxy.test"
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	f := &nativeFixture{cert: der, cfg: &tls.Config{RootCAs: roots, ServerName: "proxy.test"}, done: make(chan error, 1), started: make(chan struct{})}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = l.Addr().String()
	login := Login{Protocol: protocol, Database: "inventory", Username: "mkfixture", Code: "test-code", TLS: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	login.Denied = func() { f.denied.Add(1) }
	login.Command = command
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	go func() {
		c, err := l.Accept()
		l.Close()
		if err == nil {
			err = Serve(ctx, c, login, func(context.Context) (Session, error) { f.opened.Add(1); return f, nil })
		}
		f.done <- err
	}()
	t.Cleanup(func() { cancel(); l.Close() })
	return f
}

func TestNativeCommand(t *testing.T) {
	const forbidden = "SELECT * FROM hidden_view"
	const invalid = "DROP VIEW hidden_view"
	const allowed = "SELECT 42"
	for _, protocol := range []string{"postgres", "mysql"} {
		t.Run(protocol, func(t *testing.T) {
			ctx := t.Context()
			local := "SET extra_float_digits = 3"
			if protocol == "mysql" {
				local = "SET NAMES utf8mb4"
			}
			var events []string
			f := newNativeWithCommand(t, protocol, func(stage, sql string) error {
				events = append(events, stage+" "+sql)
				if sql == forbidden || sql == local {
					return errReadOnly
				}
				return nil
			})
			want := []string{"prepare " + forbidden, "denied-prepare " + invalid, "client " + local, "client " + local}
			if protocol == "postgres" {
				c, err := pgx.ConnectConfig(ctx, f.postgresConfig(t))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close(ctx)
				if _, err := c.Exec(ctx, "BEGIN"); err != nil {
					t.Fatal(err)
				}
				for _, sql := range []string{forbidden, invalid, local} {
					if _, err := c.Prepare(ctx, "deny", sql); err == nil {
						t.Fatal("prepare accepted")
					}
				}
				if _, err := c.Exec(ctx, local); err == nil || c.PgConn().TxStatus() != 'T' {
					t.Fatal("local command accepted or transaction lost")
				}
				if _, err := c.Prepare(ctx, "ok", allowed); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Exec(ctx, "ok"); err != nil {
					t.Fatal(err)
				}
				c.Close(ctx)
			} else {
				db := openMyTest(t, f.mysqlConfig())
				if _, err := db.ExecContext(ctx, "BEGIN"); err != nil {
					t.Fatal(err)
				}
				for _, sql := range []string{forbidden, invalid, local} {
					if _, err := db.PrepareContext(ctx, sql); err == nil {
						t.Fatal("prepare accepted")
					}
				}
				if _, err := db.ExecContext(ctx, local); err == nil {
					t.Fatal("local command accepted")
				}
				if _, err := db.ExecContext(ctx, "SET AUTOCOMMIT=1"); err == nil {
					t.Fatal("transaction lost")
				}
				want = append(want, "denied SET AUTOCOMMIT=1")
				stmt, err := db.PrepareContext(ctx, allowed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := stmt.ExecContext(ctx); err != nil {
					t.Fatal(err)
				}
				stmt.Close()
				db.Close()
			}
			f.wait(t, 1)
			want = append(want, "prepare "+allowed)
			if !slices.Equal(events, want) || f.queries.Load() != 2 || protocol == "postgres" && f.described.Load() != 1 {
				t.Fatal("incorrect command sequence or unexpected target operation", events, f.queries.Load(), f.described.Load())
			}
		})
	}
}
func (f *nativeFixture) wait(t *testing.T, expected int32) {
	t.Helper()
	select {
	case <-f.done:
		if f.opened.Load() != expected || f.closed.Load() != expected {
			t.Fatalf("open=%d close=%d", f.opened.Load(), f.closed.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session survived disconnect")
	}
}
func (f *nativeFixture) postgresConfig(t *testing.T) *pgx.ConnConfig {
	cfg, err := pgx.ParseConfig("host=127.0.0.1 user=mkfixture password=test-code dbname=inventory sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Port = uint16(netPort(f.addr))
	cfg.TLSConfig = f.cfg
	cfg.Fallbacks = nil
	return cfg
}
func netPort(addr string) int {
	_, port, _ := net.SplitHostPort(addr)
	n, _ := net.LookupPort("tcp", port)
	return n
}
func (f *nativeFixture) mysqlConfig() *mysql.Config {
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.Passwd, cfg.DBName, cfg.TLS = "tcp", f.addr, "mkfixture", "test-code", "inventory", f.cfg
	return cfg
}
func openMyTest(t *testing.T, cfg *mysql.Config) *sql.DB {
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestNativePostgres(t *testing.T) {
	ctx := t.Context()
	f := newNativeFixture(t, "postgres")
	client, err := pgx.ConnectConfig(ctx, f.postgresConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	if _, err = client.Exec(ctx, "COPY data TO STDOUT"); err == nil {
		t.Fatal("COPY accepted")
	}
	if _, err = client.Prepare(ctx, "blocked", "DELETE FROM data WHERE id = $1"); err == nil || f.denied.Load() != 2 {
		t.Fatal("read-only prepare must be rejected and audited", err, f.denied.Load())
	}
	var value string
	var missing *string
	if err = client.QueryRow(ctx, "SELECT 42", pgx.QueryExecModeSimpleProtocol).Scan(&value, &missing); err != nil || value != "42" || missing != nil {
		t.Fatal("simple", value, missing, err)
	}
	for _, arg := range []int32{7, 18} {
		if err = client.QueryRow(ctx, "SELECT $1", arg).Scan(&value, &missing); err != nil || value != fmt.Sprint(arg) || missing != nil {
			t.Fatal("prepared", value, missing, err)
		}
	}
	client.Close(ctx)
	f.wait(t, 1)
	if f.queries.Load() != 3 {
		t.Fatal("unexpected target query count", f.queries.Load())
	}
}
func TestNativeMySQL(t *testing.T) {
	ctx := t.Context()
	f := newNativeFixture(t, "mysql")
	db := openMyTest(t, f.mysqlConfig())
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "USE other"); err == nil {
		t.Fatal("database change accepted")
	}
	if _, err := db.PrepareContext(ctx, "DELETE FROM data WHERE id = ?"); err == nil || f.denied.Load() != 2 {
		t.Fatal("read-only prepare must be rejected and audited", err, f.denied.Load())
	}
	var value string
	var missing *string
	if err := db.QueryRowContext(ctx, "SELECT 42").Scan(&value, &missing); err != nil || value != "42" || missing != nil {
		t.Fatal("simple", value, missing, err)
	}
	stmt, err := db.PrepareContext(ctx, "SELECT ?")
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range []any{int64(7), "named value"} {
		if err = stmt.QueryRowContext(ctx, arg).Scan(&value, &missing); err != nil || value != fmt.Sprint(arg) || missing != nil {
			t.Fatal("prepared", value, missing, err)
		}
	}
	stmt.Close()
	db.Close()
	f.wait(t, 1)
	if f.queries.Load() != 3 {
		t.Fatal("unexpected target query count", f.queries.Load())
	}
}

func TestNativeDatabaseBoundary(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		for _, invalid := range []string{"plaintext", "certificate", "user", "database", "code"} {
			t.Run(protocol+"/"+invalid, func(t *testing.T) {
				f := newNativeFixture(t, protocol)
				var err error
				if protocol == "postgres" {
					cfg := f.postgresConfig(t)
					switch invalid {
					case "plaintext":
						cfg.TLSConfig = nil
					case "certificate":
						cfg.TLSConfig.ServerName = "other.test"
					case "user":
						cfg.User = "other"
					case "database":
						cfg.Database = "other"
					case "code":
						cfg.Password = "other"
					}
					_, err = pgx.ConnectConfig(t.Context(), cfg)
				} else {
					cfg := f.mysqlConfig()
					switch invalid {
					case "plaintext":
						cfg.TLS = nil
					case "certificate":
						cfg.TLS.ServerName = "other.test"
					case "user":
						cfg.User = "other"
					case "database":
						cfg.DBName = "other"
					case "code":
						cfg.Passwd = "other"
					}
					err = openMyTest(t, cfg).PingContext(t.Context())
				}
				if err == nil {
					t.Fatal("invalid admission accepted")
				}
				f.wait(t, 0)
			})
		}
	}
}

func TestConnectorSelectLimit(t *testing.T) {
	m := &mysqlWire{}
	for _, test := range []struct {
		q    string
		want int
	}{{"200", 200}, {"501", maxRows}, {"DEFAULT", 0}} {
		q := "SET sql_select_limit=" + test.q
		if _, ok, err := m.local(q); err != nil || !ok || m.selectLimit != test.want || Check("mysql", true, q) == nil {
			t.Fatal("unsafe local limit", q)
		}
	}
	for _, s := range []string{"0", "-1", "DEFAULT; SELECT 1", "1; DELETE FROM items", "9999999999999999", "@max"} {
		if _, ok, _ := m.local("SET SQL_SELECT_LIMIT=" + s); ok || m.selectLimit != 0 {
			t.Fatal("invalid limit accepted", s)
		}
	}
}

func TestNativeDriverSetup(t *testing.T) {
	// Driver initialization is answered locally, never by relaxing the SQL
	// policy on the target. An appended statement must invalidate the probe.
	for _, q := range []string{"SET extra_float_digits = 3", "SET application_name = 'PostgreSQL JDBC Driver'"} {
		if !pgClientSetup(q) || pgClientSetup(q+"; SELECT 1") || Check("postgres", true, q) == nil {
			t.Fatal("invalid PostgreSQL setup boundary")
		}
	}
	const probe = "/* mysql-connector-j-8.4.0 */SELECT  @@session.auto_increment_increment AS auto_increment_increment, @@character_set_client AS character_set_client"
	r, ok := myClientVariables(probe)
	if !ok || len(r.Columns) != 2 || len(r.Rows) != 1 || *r.Rows[0][1] != "utf8mb4" || Check("mysql", true, probe) == nil {
		t.Fatal("missing local driver metadata")
	}
	for _, q := range []string{probe + "; SELECT 1", probe + ", @@hidden AS hidden", probe + ", @@license AS alias"} {
		if _, ok := myClientVariables(q); ok {
			t.Fatal("unexpected variable or SQL accepted")
		}
	}
}

func TestNativeDisconnect(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		t.Run(protocol, func(t *testing.T) {
			f := newNativeFixture(t, protocol)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			complete := make(chan error, 1)
			disconnect := cancel
			if protocol == "postgres" {
				c, err := pgx.ConnectConfig(ctx, f.postgresConfig(t))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close(t.Context())
				// pgx context cancellation first tries a separate CancelRequest.
				// Drop the actual socket to test an interrupted transport.
				wire := c.PgConn().Conn()
				disconnect = func() { wire.Close() }
				go func() { _, err := c.Exec(ctx, "SELECT 99"); complete <- err }()
			} else {
				db := openMyTest(t, f.mysqlConfig())
				go func() { _, err := db.ExecContext(ctx, "SELECT 99"); complete <- err }()
			}
			select {
			case <-f.started:
			case <-time.After(3 * time.Second):
				t.Fatal("query not started")
			}
			disconnect()
			select {
			case err := <-complete:
				if err == nil {
					t.Fatal("cancelled query succeeded")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("client still waiting")
			}
			f.wait(t, 1)
		})
	}
}

func TestNativePSQL(t *testing.T) {
	bin, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql not installed")
	}
	f := newNativeFixture(t, "postgres")
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.cert}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	_, port, _ := net.SplitHostPort(f.addr)
	cmd := exec.CommandContext(ctx, bin, "-X", "-qAtw", "-v", "ON_ERROR_STOP=1", "-c", "SELECT 42")
	cmd.Env = []string{"HOME=" + dir, "PGHOST=proxy.test", "PGHOSTADDR=127.0.0.1", "PGPORT=" + port,
		"PGUSER=mkfixture", "PGDATABASE=inventory", "PGPASSWORD=test-code",
		"PGSSLMODE=verify-full", "PGSSLROOTCERT=" + path, "PGGSSENCMODE=disable"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "42|" {
		t.Fatalf("psql: %v, %q", err, out)
	}
	f.wait(t, 1)
}

package dbgate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostgresIsolatedConfig(t *testing.T) {
	for key, value := range map[string]string{
		"PGSERVICE": "", "PGHOST": "other.invalid", "PGPORT": "bad",
		"PGAPPNAME": "ambient", "PGDATABASE": "ambient", "PGUSER": "ambient",
		"PGPASSWORD": "ambient", "PGPASSFILE": "/missing", "PGOPTIONS": "ambient",
		"PGSSLMODE": "disable", "PGSSLROOTCERT": "/missing", "PGSSLKEY": "/missing",
		"PGSSLCERT": "/missing", "PGSSLNEGOTIATION": "direct", "PGCONNECT_TIMEOUT": "invalid",
		"PGTARGETSESSIONATTRS": "read-only", "PGCHANNELBINDING": "invalid", "PGREQUIREAUTH": "invalid",
	} {
		t.Setenv(key, value)
	}
	tc := &tls.Config{ServerName: "target.lab.example", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	target := Target{User: "reader", Database: "db options=unexpected", Secret: []byte("value sslmode=disable")}
	config, err := postgresConfig(target, 5433, tc)
	if err != nil {
		t.Fatal(err)
	}
	if config.Host != tc.ServerName || config.Port != 5433 || config.TLSConfig != tc || len(config.Fallbacks) != 0 ||
		config.Database != target.Database || config.User != target.User || config.Password != string(target.Secret) ||
		config.ValidateConnect != nil || config.SSLNegotiation != "postgres" || config.RuntimeParams["options"] != "" ||
		config.RuntimeParams["application_name"] != "" || config.RuntimeParams["default_transaction_read_only"] != "on" {
		t.Fatal("environment or DSN parameters affected target")
	}
	t.Setenv("PGSERVICE", "other")
	if _, err := postgresConfig(target, 5433, tc); err == nil {
		t.Fatal("ambient service accepted")
	}
}

func TestResultBounds(t *testing.T) {
	var r Result
	left := maxData
	addRow(&r, [][]byte{nil, {}, []byte("привет"), {0, 1}}, &left)
	if r.Rows[0][0] != nil || *r.Rows[0][1] != "" || *r.Rows[0][2] != "привет" || *r.Rows[0][3] != "[binary]" {
		t.Fatal("incorrect NULL, empty text or binary value")
	}
	addRow(&r, [][]byte{make([]byte, maxData)}, &left)
	if !r.Truncated || len(r.Rows) != 1 {
		t.Fatal("oversized row not truncated")
	}
	r = Result{}
	left = maxData
	for range maxRows + 1 {
		addRow(&r, [][]byte{[]byte("row")}, &left)
	}
	if !r.Truncated || len(r.Rows) != maxRows {
		t.Fatal("row cap not enforced")
	}
	for _, args := range [][]any{{make([]byte, maxData), "x"}, {strings.Repeat("x", maxData+1)}, {struct{}{}}} {
		if _, err := textArgs(args); !errors.Is(err, errParams) {
			t.Fatal("invalid parameters accepted")
		}
	}
	values, err := textArgs([]any{nil, "", "a", []byte("b"), 3, int64(-1), false, 1.25})
	if err != nil || values[0] != nil || values[1] == nil || string(values[5]) != "-1" || string(values[7]) != "1.25" {
		t.Fatal("incorrect parameter encoding")
	}
}

func TestTransactionGuards(t *testing.T) {
	ctx := t.Context()
	s := &dbSession{protocol: "postgres", control: true}
	for _, sql := range []string{"COMMIT", "ROLLBACK", "DELETE FROM items WHERE id=1", "SELECT $1"} {
		r, err := s.Query(ctx, sql)
		if err == nil || r.Transaction {
			t.Fatal("invalid transaction or argument state")
		}
	}
	s.tx = true
	for _, sql := range []string{"BEGIN", "SELECT $2", "DROP TABLE items"} {
		if r, err := s.Query(ctx, sql); err == nil || !r.Transaction {
			t.Fatal("local rejection changed transaction state")
		}
	}
	if err := s.failed(ctx, errors.New("private statement and values")); !errors.Is(err, ErrClosed) || strings.Contains(err.Error(), "private") {
		t.Fatal("uncertain failure did not close session safely")
	}
	if r, err := s.Query(ctx, "SELECT 1"); r.Transaction || !errors.Is(err, ErrClosed) {
		t.Fatal("closed connection reused")
	}
}

func TestInterruptedTransport(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := &dbSession{wire: &boundedConn{Conn: a}}
	s.wire.left.Store(1)
	go b.Write([]byte("ab"))
	if n, err := s.wire.Read(make([]byte, 2)); n != 1 || err != nil {
		t.Fatal("wire budget", n, err)
	}
	if _, err := s.wire.Read(make([]byte, 1)); !errors.Is(err, errSize) {
		t.Fatal("wire limit ignored")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.Close(); s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close blocked behind an active query")
	}
	if _, err := a.Write([]byte("a")); err == nil {
		t.Fatal("wire remained open")
	}
}

func TestOpenRejectsInvalidTarget(t *testing.T) {
	for _, address := range []string{"localhost", "localhost:0", "db.example:65536", "/tmp:5432", "user@db.example:5432"} {
		target := Target{Protocol: "postgres", Address: address, CA: "/missing", Database: "data", User: "private-name", Secret: []byte("private-secret")}
		_, err := Open(context.Background(), target)
		if !errors.Is(err, errConnect) || strings.Contains(err.Error(), "private") {
			t.Fatal("bad target or secret disclosure")
		}
	}
}

// Use a disposable loopback server and stop at authentication. Credentials
// must only arrive when both the trust anchor and the IP SAN match.
func TestTargetTLS(t *testing.T) {
	cert := func(ip string) tls.Certificate {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		x := x509.Certificate{
			SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP(ip)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, &x, &x, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	for _, protocol := range []string{"postgres", "mysql"} {
		for _, mode := range []string{"valid", "other-name", "untrusted"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				ip := "127.0.0.1"
				if mode == "other-name" {
					ip = "192.0.2.1"
				}
				pair := cert(ip)
				trusted := pair
				if mode == "untrusted" {
					trusted = cert(ip)
				}
				ca := filepath.Join(t.TempDir(), "ca.pem")
				block := &pem.Block{Type: "CERTIFICATE", Bytes: trusted.Certificate[0]}
				if err := os.WriteFile(ca, pem.EncodeToMemory(block), 0600); err != nil {
					t.Fatal(err)
				}
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				accepted := make(chan bool, 1)
				login := Login{Protocol: protocol, Database: "fixture", Username: "example", Code: "test",
					TLS: &tls.Config{Certificates: []tls.Certificate{pair}}}
				go func() {
					authenticated := false
					if c, err := l.Accept(); err == nil {
						Serve(ctx, c, login, func(context.Context) (Session, error) {
							authenticated = true
							return nil, errLogin
						})
					}
					accepted <- authenticated
				}()
				_, err = Open(ctx, Target{Protocol: protocol, Address: l.Addr().String(), Database: login.Database,
					User: login.Username, CA: ca, Secret: []byte(login.Code)})
				if !errors.Is(err, errConnect) {
					t.Fatal("expected sanitized connection error")
				}
				select {
				case authenticated := <-accepted:
					if authenticated != (mode == "valid") {
						t.Fatal("unexpected credential exchange")
					}
				case <-ctx.Done():
					t.Fatal("TLS connection did not terminate")
				}
			})
		}
	}
}

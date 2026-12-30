package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/localuser"
)

// Only the isolated lab created by test/database/smoke.sh may be used here.
func TestDBPortal(t *testing.T) {
	dir := os.Getenv("MAYAK_DB_TEST_DIR")
	if dir == "" {
		t.Skip("requires a disposable PostgreSQL and MySQL lab")
	}
	read := func(name string) string {
		t.Helper()
		d, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(d))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(read("ca.pem"))) {
		t.Fatal("lab CA")
	}
	for _, tc := range []struct{ protocol, prefix string }{{"postgres", "pg"}, {"mysql", "my"}} {
		t.Run(tc.protocol, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := l.Addr().(*net.TCPAddr).Port
			l.Close()
			address := read(tc.prefix + ".endpoint")
			remotePass := read(tc.prefix + "writer.pass")
			publisher := map[string]any{
				"audit":        ad.AuditConfig{Full: true, Reviewers: []string{"local:admin"}, Deny: []ad.DenyRule{{Name: "blocked-view", Operation: "SELECT", Object: "items_view"}}},
				"destinations": []map[string]any{{"protocol": tc.protocol, "target": address, "database": "lab", "user": "editor", "control": true, "ca": filepath.Join(dir, "ca.pem")}},
				"db":           ad.DBConfig{Host: "127.0.0.1", Bind: "127.0.0.1", Ports: []int{port}, Cert: filepath.Join(dir, "gateway.pem"), Key: filepath.Join(dir, "gateway.key")},
			}
			_, request, login, admin, userPass := testPortal(t, publisher, remotePass)
			spec := ad.Spec{Name: "Sales", Scope: ad.Scope{Protocol: tc.protocol, Target: address, Database: "lab", User: "editor"}}
			// Intentionally use the writer's database account with a read-only
			// publication to verify that the gateway itself enforces the lower limit.
			edit := ad.Edit{Revision: "initial", Spec: spec, Secret: remotePass}
			var inv ad.Inventory
			request(admin, "PUT", "/api/connections", edit, 200, &inv)
			var list struct {
				localuser.List
				Targets []ad.LocalTarget
			}
			request(admin, "GET", "/api/users", nil, 200, &list)
			if len(list.Targets) != 1 || list.Targets[0].Control {
				t.Fatal("unexpected access level")
			}
			grant := localuser.Edit{Revision: list.Revision, Username: "operator", Password: userPass, Grants: []string{list.Targets[0].ID}}
			request(admin, "PUT", "/api/users", grant, 200, &list)
			u := login("operator", userPass)
			var cards []ad.Card
			request(u, "GET", "/api/desktops", nil, 200, &cards)
			if len(cards) != 1 || !cards[0].Native || cards[0].Control || cards[0].Database != "lab" {
				t.Fatal("missing or incorrect database card")
			}
			path := "/api/desktops/" + cards[0].ID + "/db"
			request(admin, "POST", path, nil, 404, nil)
			request(admin, "POST", path+"/native", nil, 404, nil)
			var web ad.DBAdmission
			request(u, "POST", path, nil, 200, &web)
			expected := 1
			if _, err := os.Stat(filepath.Join(dir, "views")); err == nil {
				expected = 2
				if tc.protocol == "postgres" {
					expected++
				}
			}
			if web.Token == "" || web.Version == "" || web.Code != "" || len(web.Tables) != expected || web.Tables[0].Name != "items" {
				t.Fatal("unexpected visible tables or credentials")
			}
			request(u, "POST", path, nil, 409, nil)
			q := func(text string, status int) dbgate.Result {
				t.Helper()
				var result dbgate.Result
				request(u, "POST", path+"/query", map[string]string{"token": web.Token, "sql": text}, status, &result)
				return result
			}
			request(admin, "POST", path+"/close", map[string]string{"token": web.Token}, 404, nil)
			request(admin, "POST", path+"/query", map[string]string{"token": web.Token, "sql": "SELECT 1"}, 404, nil)
			request(u, "POST", path+"/query", map[string]string{"token": web.Token, "sql": "SELECT 1", "database": "other"}, 400, nil)
			if r := q("SELECT id,name FROM items WHERE id=1", 200); len(r.Rows) != 1 || len(r.Rows[0]) != 2 || r.Rows[0][1] == nil || *r.Rows[0][1] != "Маяк" {
				t.Fatal("missing row")
			}
			request(u, "GET", "/api/db-audit", nil, 403, nil)
			request(u, "POST", path+"/action", map[string]any{"token": web.Token, "action": "click", "x": 10, "y": 500}, 204, nil)
			q("SELECT * FROM hidden_data", 422)
			q("SELECT * FROM items_view", 422)
			q("BEGIN", 200)
			if !q("DELETE FROM items WHERE id=3", 422).Transaction {
				t.Fatal("unexpected transaction state")
			}
			q("ROLLBACK", 200)
			var native ad.DBAdmission
			request(u, "POST", path+"/native", nil, 200, &native)
			if native.Token != "" || native.Username == spec.User || native.Code == "" || native.Code == remotePass {
				t.Fatal("incorrect native login")
			}
			conn := testDBClient(t, tc.protocol, roots, native)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			var value string
			param := "?"
			if tc.protocol == "postgres" {
				param = "$1"
			}
			if err := conn.QueryRowContext(ctx, "SELECT name FROM items WHERE id="+param, 1).Scan(&value); err != nil || value != "Маяк" {
				t.Fatalf("native prepared read: %v", err)
			}
			if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.ExecContext(ctx, "DELETE FROM items WHERE id=3"); err == nil {
				t.Fatal("native role escalation")
			}
			if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.QueryContext(ctx, "SELECT name FROM items_view WHERE id="+param, 1); err == nil {
				t.Fatal("forbidden prepared statement")
			}
			if expected > 1 {
				q("SELECT id FROM items WHERE name='secret-literal'", 200)
				if tc.protocol == "postgres" {
					q("SELECT id FROM public.items_materialized", 200)
				}
				checkSQLSimulation(t, request, admin, u, cards[0].ID, tc.protocol)
				// Neither lifting a deny nor proposing write access in a draft
				// should change the open connection or dispatch a statement.
				q("SELECT * FROM items_view", 422)
				q("BEGIN", 200)
				q("DELETE FROM items WHERE id=3", 422)
				q("ROLLBACK", 200)
				if result := q("SELECT id FROM items ORDER BY id", 200); len(result.Rows) != 3 {
					t.Fatal("simulation changed data")
				}
			}
			var summary ad.DBAuditSummary
			request(admin, "GET", "/api/db-audit", nil, 200, &summary)
			if len(summary.Active) != 2 || len(summary.Alerts) < 2 || !summary.Full {
				t.Fatal("incomplete audit")
			}
			for _, session := range summary.Sessions {
				if session.Kind == "read" || session.Kind == "policy" {
					continue
				}
				var events struct {
					Events []dbaudit.Event `json:"events"`
				}
				endpoint := "/api/db-audit/" + session.Session
				request(u, "GET", endpoint, nil, 403, nil)
				request(admin, "GET", endpoint+"?after=0", nil, 200, &events)
				data, _ := json.Marshal(events)
				if strings.Contains(string(data), remotePass) || strings.Contains(string(data), native.Code) || strings.Contains(string(data), web.Token) {
					t.Fatal("credentials in audit")
				}
				denied, rows, click := false, false, false
				for _, e := range events.Events {
					if e.Rule == "blocked-view" && e.Alert {
						denied = true
					}
					if e.Kind == "reply" && strings.Contains(string(e.Data), "Маяк") {
						rows = true
					}
					if e.Kind == "ui" && strings.Contains(string(e.Data), "click") {
						click = true
					}
				}
				if !denied || !rows || (session.Client == "web" && !click) {
					t.Fatalf("missing audit events %s denied=%t rows=%t click=%t", session.Client, denied, rows, click)
				}
				if session.Client == "web" {
					request(u, "POST", endpoint+"/stop", struct{}{}, 403, nil)
					request(admin, "POST", endpoint+"/stop", struct{}{}, 204, nil)
					request(u, "POST", path+"/query", map[string]string{"token": web.Token, "sql": "SELECT 1"}, 404, nil)
				}
			}
			edit.Original, edit.Secret, edit.Revision, edit.Spec.Control = spec.Key(), "", inv.Revision, true
			request(admin, "PUT", "/api/connections", edit, 200, nil)
			request(u, "GET", "/api/desktops", nil, 200, &cards)
			if len(cards) != 0 {
				t.Fatal("permission upgrade inherited by local account")
			}
			request(u, "POST", path+"/query", map[string]string{"token": web.Token, "sql": "SELECT 1"}, 404, nil)
			for {
				if err := conn.QueryRowContext(ctx, "SELECT 1").Scan(&value); err != nil {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("native session survived revocation")
				}
				time.Sleep(25 * time.Millisecond)
			}
			if ctx.Err() != nil {
				t.Fatal("revocation timed out")
			}
		})
	}
}

func testDBClient(t *testing.T, protocol string, roots *x509.CertPool, a ad.DBAdmission) *sql.Conn {
	t.Helper()
	config := &tls.Config{ServerName: a.Host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	var db *sql.DB
	if protocol == "postgres" {
		cfg, err := pgx.ParseConfig("host=localhost user=test password=test dbname=lab sslmode=verify-full sslkey='' sslcert='' sslrootcert=''")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = a.Host, uint16(a.Port), a.Username, a.Code, a.Database
		cfg.TLSConfig, cfg.Fallbacks = config, nil
		cfg.RuntimeParams = map[string]string{}
		db = stdlib.OpenDB(*cfg)
	} else {
		cfg := mysql.NewConfig()
		cfg.Addr = net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
		cfg.Net, cfg.User, cfg.Passwd, cfg.DBName, cfg.TLS = "tcp", a.Username, a.Code, a.Database, config
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		db = sql.OpenDB(c)
	}
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

package dbgate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Optional isolated lab. Each engine has a TLS endpoint, an analyst with
// SELECT on lab.items, and an editor with DML rights on that table only.
// The lab reserves id 923 for this test. Never run against production.
func TestDBTarget(t *testing.T) {
	dir := os.Getenv("MAYAK_DB_TEST_DIR")
	if dir == "" {
		t.Skip("set MAYAK_DB_TEST_DIR for the isolated database lab")
	}
	read := func(file string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal("missing lab fixture", file)
		}
		return bytes.TrimRight(data, "\r\n")
	}
	for _, tc := range []struct{ protocol, prefix, param string }{
		{"postgres", "pg", "$1"}, {"mysql", "my", "?"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			ctx := t.Context()
			open := func(control bool) Session {
				t.Helper()
				target := Target{
					Protocol: tc.protocol, Address: string(read(tc.prefix + ".endpoint")),
					Database: "lab", CA: filepath.Join(dir, "ca.pem"), Control: control,
				}
				if control {
					target.User, target.Secret = "editor", read(tc.prefix+"writer.pass")
				} else {
					target.User, target.Secret = "analyst", read(tc.prefix+"reader.pass")
				}
				defer clear(target.Secret)
				s, err := Open(ctx, target)
				if err != nil {
					t.Fatal("connect", err)
				}
				t.Cleanup(s.Close)
				return s
			}
			query := func(s Session, tx bool, sql string, args ...any) Result {
				t.Helper()
				result, err := s.Query(ctx, sql, args...)
				if err != nil || result.Transaction != tx {
					t.Fatalf("unexpected transaction=%v, error=%v", result.Transaction, err)
				}
				return result
			}
			reader, writer := open(false), open(true)
			schema := "lab"
			if tc.protocol == "postgres" {
				schema = "public"
			}
			want := []Table{{Schema: schema, Name: "items", Kind: "table"}}
			hidden := []string{"hidden_data"}
			// Earlier external lab fixtures only contained tables.
			if _, err := os.Stat(filepath.Join(dir, "views")); err == nil {
				if tc.protocol == "postgres" {
					want = append(want, Table{Schema: schema, Name: "items_materialized", Kind: "materialized"})
					hidden = append(hidden, "hidden_materialized")
				}
				want = append(want, Table{Schema: schema, Name: "items_view", Kind: "view"})
				hidden = append(hidden, "hidden_view")
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			for _, s := range []Session{reader, writer} {
				tables, err := s.Tables(ctx)
				if err != nil || !slices.Equal(tables, want) {
					t.Fatal("unexpected metadata access", tables, err)
				}
				for _, view := range want[1:] {
					r := query(s, false, "SELECT name FROM "+view.Name+" WHERE id="+tc.param, 1)
					if len(r.Rows) != 1 || r.Rows[0][0] == nil || *r.Rows[0][0] != "Маяк" {
						t.Fatal("unexpected view result", view.Name)
					}
				}
				for _, name := range hidden {
					if _, err := s.Query(ctx, "SELECT * FROM "+name); err == nil || strings.Contains(err.Error(), name) {
						t.Fatal("target rights not enforced or error disclosed SQL", name)
					}
				}
			}
			if r := query(reader, false, "SELECT id,name FROM items ORDER BY id LIMIT 2"); len(r.Rows) != 2 || len(r.Columns) != 2 {
				t.Fatal("unexpected data shape")
			}
			query(reader, true, "BEGIN")
			if tc.protocol == "postgres" {
				r := query(reader, true, "SHOW transaction_read_only")
				if len(r.Rows) != 1 || r.Rows[0][0] == nil || *r.Rows[0][0] != "on" {
					t.Fatal("not a read-only server transaction")
				}
				params, cols, err := reader.(*dbSession).Describe(ctx, "SELECT name FROM items WHERE id=$1")
				if err != nil || len(params) != 1 || len(cols) != 1 {
					t.Fatal("describe", err)
				}
			}
			if r, err := reader.Query(ctx, "DELETE FROM items WHERE id=923"); !errors.Is(err, errReadOnly) || !r.Transaction {
				t.Fatal("read-only access failed")
			}
			query(reader, false, "ROLLBACK")
			if _, err := writer.Query(ctx, "UPDATE items SET name='test' WHERE id=923"); !IsDenied(err) {
				t.Fatal("write allowed outside transaction")
			}
			const lookup = "SELECT name FROM items WHERE id="
			check := func(s Session, tx bool, expected int) {
				t.Helper()
				if len(query(s, tx, lookup+tc.param, "923").Rows) != expected {
					t.Fatal("unexpected visibility across transactions")
				}
			}
			check(reader, false, 0)
			// Remove only our own fixture even if a later assertion fails.
			defer func() {
				writer.Close()
				cleanup := open(true)
				query(cleanup, true, "BEGIN")
				query(cleanup, true, "DELETE FROM items WHERE id=923 AND name='mayak-db-test'")
				query(cleanup, false, "COMMIT")
			}()
			const insert = "INSERT INTO items (id,name) VALUES (923,'mayak-db-test')"
			query(writer, true, "BEGIN")
			if query(writer, true, insert).Affected != 1 {
				t.Fatal("insert count")
			}
			check(writer, true, 1)
			check(reader, false, 0)
			query(writer, false, "ROLLBACK")
			check(reader, false, 0)
			query(writer, true, "BEGIN")
			query(writer, true, insert)
			query(writer, false, "COMMIT")
			check(reader, false, 1)
			query(writer, true, "BEGIN")
			if query(writer, true, "UPDATE items SET name="+tc.param+" WHERE id=923", "updated").Affected != 1 {
				t.Fatal("update count")
			}
			if r, err := writer.Query(ctx, insert); err == nil || r.Transaction || errors.Is(err, ErrClosed) {
				t.Fatal("duplicate key should roll back without disconnect")
			}
			r := query(reader, false, lookup+tc.param, "923")
			if len(r.Rows) != 1 || r.Rows[0][0] == nil || *r.Rows[0][0] != "mayak-db-test" {
				t.Fatal("error did not roll back previous update")
			}
			query(writer, true, "BEGIN")
			query(writer, true, "DELETE FROM items WHERE id=923")
			blocked := open(true)
			query(blocked, true, "BEGIN")
			done := make(chan error, 1)
			go func() {
				_, err := blocked.Query(ctx, "DELETE FROM items WHERE id=923")
				done <- err
			}()
			select {
			case <-done:
				t.Fatal("second writer should wait for row lock")
			case <-time.After(100 * time.Millisecond):
			}
			blocked.Close()
			select {
			case err := <-done:
				if !errors.Is(err, ErrClosed) {
					t.Fatal("blocked query did not terminate with ErrClosed")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Close did not interrupt the blocked query")
			}
			writer.Close()
			writer.Close()
			check(reader, false, 1)
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := reader.Query(canceled, "SELECT 1"); !errors.Is(err, ErrClosed) {
				t.Fatal("canceled connection not invalidated")
			}
		})
	}
}

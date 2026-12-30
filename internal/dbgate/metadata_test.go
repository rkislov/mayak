package dbgate

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type testCatalog struct {
	nativeFixture
	requests []MetadataRequest
}

func (c *testCatalog) Metadata(_ context.Context, m MetadataRequest) (Result, error) {
	c.requests = append(c.requests, m)
	return Result{Transaction: true}, nil
}

func TestPrivateMetadata(t *testing.T) {
	encode := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	name := "Зал_% \n\t' AND 1=1"
	sql := metadataPrefix + "columns " + encode("public") + " " + encode(name) + " 256"
	for _, protocol := range []string{"postgres", "mysql"} {
		catalog := &testCatalog{}
		n := nativeConn{ctx: t.Context(), session: catalog, login: Login{Protocol: protocol, Control: true}}
		if _, err := n.query(sql); err == nil {
			t.Fatal("ordinary client accepted metadata")
		}
		n.login.AllowMetadata = true
		if _, err := n.query(sql); err != nil || !n.tx {
			t.Fatal("valid request", err)
		}
		for _, bad := range []string{
			"other - - 0", "schemas - - 0; SELECT 1", "current - - 256", "current - QQ 0", "schemas QQ - 0",
			"columns QQ== - 0", "tables _w - 0", "tables AA - 0", "tables QQ\n - 0", "tables  - 0", "tables - - -256",
			"tables - - 257", "tables - - 000", "tables - - 33024", "tables - - 0 ", "indexes - - 0;", "primary - - +0",
			"imported - " + encode(strings.Repeat("X", 257)) + " 0",
		} {
			if r, err := n.query(metadataPrefix + bad); err == nil || !r.Transaction {
				t.Errorf("accepted %q or lost transaction", bad)
			}
		}
		if _, err := n.query(sql, "parameter"); err == nil {
			t.Error("accepted extra parameters")
		}
		if catalog.queries.Load() != 0 || !slices.Equal(catalog.requests, []MetadataRequest{{Kind: "columns", Schema: "public", Table: name, Offset: 256}}) {
			t.Fatalf("invalid dispatch: %+v", catalog.requests)
		}
	}
}

func TestDBMetadata(t *testing.T) {
	dir := os.Getenv("MAYAK_DB_TEST_DIR")
	if dir == "" {
		t.Skip("set MAYAK_DB_TEST_DIR for the isolated database lab")
	}
	if _, err := os.Stat(filepath.Join(dir, "metadata")); os.IsNotExist(err) {
		t.Skip("old schema without catalog fixtures")
	}
	read := func(file string) string {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	for _, tc := range []struct {
		protocol, prefix, schema, view, pk string
		schemas, tables                    int
	}{
		{"postgres", "pg", "public", "reporting", "departments_pk", 3, 5},
		{"mysql", "my", "lab", "lab", "PRIMARY", 1, 5},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			ctx := t.Context()
			target := Target{Protocol: tc.protocol, Address: read(tc.prefix + ".endpoint"), Database: "lab", User: "catalog_reader",
				Secret: []byte(read(tc.prefix + "meta.pass")), CA: filepath.Join(dir, "ca.pem")}
			defer clear(target.Secret)
			db, err := Open(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.Query(ctx, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			page := func(kind, schema, table string, offset int) [][]string {
				t.Helper()
				r, err := db.(MetadataSession).Metadata(ctx, MetadataRequest{Kind: kind, Schema: schema, Table: table, Offset: offset})
				if err != nil || r.Tag != metadataTag || !r.Transaction || r.Truncated {
					t.Fatalf("%s %q.%q invalid page: %v", kind, schema, table, err)
				}
				var rows [][]string
				for _, row := range r.Rows {
					var cells []string
					for _, v := range row {
						cell := "<null>"
						if v != nil {
							cell = *v
						}
						if strings.Contains(cell, "restricted_") {
							t.Fatalf("disclosed restricted object in %s", kind)
						}
						cells = append(cells, cell)
					}
					rows = append(rows, cells)
				}
				return rows
			}
			expect := func(rows [][]string, n int, parts ...string) {
				t.Helper()
				if n >= 0 && len(rows) != n {
					t.Errorf("want %d rows, got %v", n, rows)
				}
				for _, part := range parts {
					if !slices.ContainsFunc(rows, func(row []string) bool { return strings.Contains(strings.Join(row, "|"), part) }) {
						t.Errorf("missing %q in %v", part, rows)
					}
				}
			}
			s := tc.schema
			expect(page("current", "", "", 0), 1, s)
			schemas := page("schemas", "", "", 0)
			expect(schemas, tc.schemas, s)
			tables := page("tables", "", "", 0)
			expect(tables, tc.tables, s+"|employees|table|Сотрудники", tc.view+"|staff_roster|view")
			if tc.protocol == "postgres" {
				expect(schemas, 3, "archive", "reporting")
				expect(tables, 5, "public|items_materialized|materialized")
				expect(page("indexes", s, "employees", 0), 6, "employees_lower_idx|0|1|lower", "salary IS NOT NULL")
			} else {
				expect(page("columns", s, "mixed_columns", 0), 2, "|tenant_id|", "|ref|3|bigint unsigned|20|")
				for _, kind := range []string{"indexes", "primary", "imported"} {
					expect(page(kind, s, "mixed_columns", 0), 0)
				}
				names, err := db.Query(ctx, "SHOW TABLES")
				if err != nil || len(names.Rows) != len(tables) || !slices.Equal(names.Columns, []string{"Tables_in_lab"}) {
					t.Fatalf("SHOW TABLES visibility: %d %v", len(names.Rows), err)
				}
			}
			list, err := db.Tables(ctx)
			if err != nil || len(list) != len(tables) {
				t.Fatal("web vs JDBC visibility", list, err)
			}
			expect(page("columns", s, "wide_table", 0), 256, "|c256|256|")
			expect(page("columns", s, "wide_table", 256), 4, "|c257|257|", "|c260|260|")
			expect(page("columns", tc.view, "staff_roster", 0), 2, "|id|1|", "|name|2|")
			expect(page("columns", s, "employees", 0), 7, "|name|4|varchar|100|<null>|<null>|0|<null>|ФИО|0|0|", "|12|2|10|1|0", "|1|0|<null>", "|0|1|")
			expect(page("indexes", s, "employees", 0), -1, "employees_name_uq|1|1|tenant_id", "employees_name_uq|1|2|name", "employees_salary_idx|0|2|salary|D")
			expect(page("primary", s, "departments", 0), 2, "|tenant_id|1|"+tc.pk, "|dept_id|2|"+tc.pk)
			imported := page("imported", s, "employees", 0)
			expect(imported, 2, "|departments|tenant_id|"+s+"|employees|tenant_id|1|0|1|employees_department_fk|"+tc.pk+"|7", "|dept_id|2|0|1|")
			exported := page("exported", s, "departments", 0)
			if !slices.EqualFunc(imported, exported, slices.Equal[[]string]) {
				t.Errorf("incoming/outgoing mismatch %v and %v", imported, exported)
			}
			expect(page("exported", s, "employees", 0), 0)
			for _, kind := range []string{"tables", "columns", "indexes", "primary", "imported", "exported"} {
				expect(page(kind, s, "restricted_notes", 0), 0)
				expect(page(kind, s, "restricted_parent", 0), 0)
				expect(page(kind, s, "' OR '1'='1", 0), 0)
				expect(page(kind, "other", "employees", 0), 0)
				expect(page(kind, s, "employees", 256), 0)
			}
			if _, err := db.Query(ctx, "ROLLBACK"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

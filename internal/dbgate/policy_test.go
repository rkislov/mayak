package dbgate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestInspect(t *testing.T) {
	for _, test := range []struct {
		protocol, sql, tag, object, masked string
		ok                                 bool
	}{
		{"postgres", `SELECT name FROM "Public"."Items_view" WHERE id=$1 AND name='O''Brien' LIMIT 20;`,
			"SELECT", "public.items_view", `SELECT name FROM "Public" . "Items_view" WHERE id = ? AND name = ? LIMIT ?`, true},
		{"mysql", "UPDATE `Items` SET price=-123.50 WHERE id=?", "UPDATE", "items", "UPDATE `Items` SET price = ? WHERE id = ?", true},
		{"postgres", "DELETE FROM app.items WHERE id=123", "DELETE", "app.items", "DELETE FROM app . items WHERE id = ?", true},
		{"mysql", "INSERT INTO Items (id) VALUES (10)", "INSERT", "items", "INSERT INTO Items ( id ) VALUES ( ? )", true},
		{"postgres", "SELECT 'море',TRUE,NULL,FALSE,12.25", "SELECT", "", "SELECT ? , ? , ? , ? , ?", true},
		{"mysql", "START TRANSACTION", "BEGIN", "", "START TRANSACTION", true},
		{"postgres", "  select 'unclosed secret", "SELECT", "", "SELECT [masked]", false},
		{"postgres", "SELECT 'hidden'; SELECT other", "SELECT", "", "SELECT [masked]", false},
		{"mysql", "SET PASSWORD = 'hidden'", "SET", "", "SET [masked]", false},
		{"mysql", "myveryprivatecommand 'hidden'", "UNKNOWN", "", "UNKNOWN [masked]", false},
		{"postgres", "SELECT2myprivatecommand", "UNKNOWN", "", "UNKNOWN [masked]", false},
		{"postgres", "", "UNKNOWN", "", "UNKNOWN [masked]", false},
	} {
		tag, object, masked, ok := Inspect(test.protocol, test.sql)
		if tag != test.tag || object != test.object || masked != test.masked || ok != test.ok {
			t.Errorf("Inspect got %q %q %q %v, want %q %q %q %v", tag, object, masked, ok, test.tag, test.object, test.masked, test.ok)
		}
	}
}

func TestIsDenied(t *testing.T) {
	for _, err := range []error{errPolicy, errReadOnly, errBeginRequired, CheckAccess("BEGIN", true, true, false), CheckAccess("COMMIT", true, false, false)} {
		if !IsDenied(fmt.Errorf("wrapped: %w", err)) {
			t.Error("unclassified denial", err)
		}
	}
	for _, err := range []error{nil, errParams, ErrClosed, errors.New("syntax error")} {
		if IsDenied(err) {
			t.Error("not a policy decision", err)
		}
	}
}

func TestSQLPolicy(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		for _, sql := range []string{
			"SELECT 1", "SELECT current_user", "select VERSION() as server_version;",
			"SELECT name,id FROM items WHERE id >= 1 AND name IS NOT NULL ORDER BY id DESC LIMIT 20",
			"SELECT COUNT(*) FROM items", "SELECT name,COUNT(id) FROM items GROUP BY name",
			"SELECT * FROM items WHERE name='O''Brien; пример' OR id=-2", "SELECT NULL, true, false, 1.25",
			"BEGIN", "BEGIN TRANSACTION", "START TRANSACTION", "COMMIT", "ROLLBACK;",
		} {
			if err := Check(protocol, false, sql); err != nil {
				t.Errorf("rejected %s %q: %v", protocol, sql, err)
			}
		}
		for _, sql := range []string{
			"INSERT INTO items (id,name) VALUES (10,'one'), (11,'two')",
			"UPDATE items SET name='three', id=12 WHERE id=11",
			"DELETE FROM items WHERE id=12",
		} {
			if Check(protocol, true, sql) != nil || !errors.Is(Check(protocol, false, sql), errReadOnly) {
				t.Errorf("incorrect write policy for %s %q", protocol, sql)
			}
		}
		for _, sql := range []string{
			"", ";", "BEGIN;;", "SELECT 1; SELECT 2", "SELECT 1 -- comment", "SELECT 1 # comment",
			"SELECT 'a\\b'", "SELECT 'unclosed", "SELECT 1\x00", "SELECT 1 /* ignored */",
			"SELECT /*! SQL_NO_CACHE */ 1", "SELECT * FROM items FOR UPDATE", "SELECT 1 INTO temp",
			"SELECT * FROM items INTO OUTFILE 'file'", "SELECT @name", "SELECT @@version",
			"SELECT load_file('file')", "SELECT pg_catalog.pg_sleep(0)", "SELECT version(1)",
			"SELECT * FROM diagnose()", "SELECT COUNT(other())", "SELECT (SELECT 1)",
			"SELECT * FROM items WHERE id=other()", "SELECT * FROM items ORDER BY other()",
			"SELECT 1 UNION SELECT 2", "WITH c AS (DELETE FROM items) SELECT 1",
			"SET ROLE editor", "SET TRANSACTION READ WRITE", "USE other", "COPY items TO STDOUT",
			"CREATE TABLE foo (n int)", "ALTER TABLE foo RENAME TO bar", "DROP DATABASE db",
			"EXECUTE test", "PREPARE stmt FROM 'SELECT 1'", "CALL another()", "COMMIT AND CHAIN",
			"INSERT INTO items(id) SELECT 1", "INSERT INTO items (id) VALUES (other())",
			"UPDATE items SET name='a'", "DELETE FROM items", "DELETE FROM items WHERE 1=1",
			"SELECT * FROM items LIMIT -1", "SELECT * FROM items LIMIT", "SELECT * FROM items LIMIT 1 OFFSET 2",
			"SELECT * FROM items WHERE id IN (SELECT 1)", "SELECT '$$'::text", "SELECT $$test$$",
		} {
			if Check(protocol, true, sql) == nil {
				t.Errorf("accepted %s %q", protocol, sql)
			}
		}
	}
}

func TestSQLDialects(t *testing.T) {
	for _, tc := range []struct {
		sql string
		pg  bool
		n   int
	}{
		{`SELECT "id" FROM "public"."items" WHERE id=$1 OR id=$1`, true, 1},
		{"SELECT current_database()", true, 0},
		{"SHOW transaction_read_only", true, 0},
		{"INSERT INTO public.items (id,name) VALUES ($1,$2)", true, 2},
		{"SELECT `id` FROM `items` WHERE id=? OR name=?", false, 2},
		{"SELECT DATABASE(), USER(), CURRENT_USER()", false, 0},
		{"SHOW TABLES", false, 0},
	} {
		for _, protocol := range []string{"postgres", "mysql"} {
			q, err := parseStatement(protocol, true, tc.sql)
			if (protocol == "postgres") == tc.pg {
				if err != nil || q.params != tc.n {
					t.Errorf("incorrect placeholders for %q: %d %v", tc.sql, q.params, err)
				}
			} else if err == nil {
				t.Errorf("wrong dialect accepted for %q", tc.sql)
			}
		}
	}
	for _, sql := range []string{
		"SELECT * FROM another.items", "SELECT * FROM `another`.`items`",
		"DELETE FROM another.items WHERE id=?", "INSERT INTO another.items (id) VALUES (1)",
		"UPDATE another.items SET name='x' WHERE id=?",
	} {
		if Check("mysql", true, sql) == nil {
			t.Errorf("cross-database access: %q", sql)
		}
	}
}

func TestSQLBounds(t *testing.T) {
	for _, sql := range []string{
		"SELECT $0", "SELECT $129", "SELECT $012", "SELECT $", "SELECT " + strings.Repeat("x", 64<<10),
		"SELECT " + strings.Repeat("1,", 4096) + "1",
	} {
		if Check("postgres", true, sql) == nil {
			t.Fatal("invalid SQL length or placeholder accepted")
		}
	}
	for _, sql := range []string{"SELECT 1", "SELECT 1 LIMIT 999999;\n"} {
		q, err := parseStatement("postgres", false, sql)
		if err != nil || q.text != "SELECT 1 LIMIT 501" {
			t.Fatal("server-side row limit", q.text, err)
		}
	}
	if err := Check("sqlite", true, "SELECT 1"); err == nil {
		t.Fatal("unknown protocol")
	}
}

package dbgate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDBTargetRights(t *testing.T) {
	dir := os.Getenv("MAYAK_DB_TEST_DIR")
	if dir == "" {
		t.Skip("requires disposable database lab")
	}
	if _, err := os.Stat(filepath.Join(dir, "privileges")); err != nil {
		t.Skip("no privilege fixtures")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	for _, tc := range []struct{ protocol, prefix string }{{"postgres", "pg"}, {"mysql", "my"}} {
		t.Run(tc.protocol, func(t *testing.T) {
			ctx := t.Context()
			s, err := Open(ctx, Target{Protocol: tc.protocol, Address: read(tc.prefix + ".endpoint"), Database: "lab", User: "access_demo", CA: filepath.Join(dir, "ca.pem"), Secret: []byte(read(tc.prefix + "rights.pass")), Control: true})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			snap, err := CapturePrivileges(ctx, s)
			if err != nil || snap == nil {
				t.Fatalf("capture %v", err)
			}
			check := func(sql, want string) *AccessFacts {
				t.Helper()
				a, _, ok := Analyze(tc.protocol, sql)
				if !ok {
					t.Fatal("parse", sql)
				}
				f := snap.Project(a)
				if got := AccessResult(a.Operation, f); got != want {
					t.Errorf("%s: got %s want %s, %+v", sql, got, want, f)
				}
				return f
			}
			execute := func(sql string, pass bool) Result {
				t.Helper()
				r, err := s.Query(ctx, sql)
				if (err == nil) != pass {
					t.Fatalf("unexpected target result for %q: %v", sql, err)
				}
				return r
			}
			check("SELECT id FROM restricted_columns", "granted")
			check("SELECT label FROM restricted_columns", "denied")
			check("UPDATE restricted_columns SET label='new' WHERE id=1", "granted")
			check("UPDATE restricted_columns SET label='new' WHERE label='old'", "denied")
			check("DELETE FROM restricted_columns WHERE id=1", "denied")
			check("UPDATE access_view SET id=2 WHERE id=1", "denied")
			execute("SELECT id FROM restricted_columns", true)
			execute("SELECT label FROM restricted_columns", false)
			execute("BEGIN", true)
			execute("UPDATE restricted_columns SET label='new' WHERE id=1", true)
			execute("ROLLBACK", true)
			if tc.protocol == "postgres" {
				f := check("SELECT * FROM ledger", "conditional")
				if len(f.Policies) != 1 || f.Policies[0].Name != "region" {
					t.Fatal("wrong applicable policies")
				}
				if len(execute("SELECT * FROM ledger", true).Rows) != 1 {
					t.Fatal("expected one visible row")
				}
				check("SELECT * FROM access_view", "indirect")
				check("SELECT * FROM sealed", "filtered")
				if len(execute("SELECT * FROM sealed", true).Rows) != 0 {
					t.Fatal("missing default deny")
				}
				if f := check("SELECT * FROM own_items", "granted"); f.RLS != "bypass" {
					t.Fatal(f)
				}
				if f := check("SELECT * FROM forced_items", "filtered"); !f.Forced {
					t.Fatal(f)
				}
				if len(execute("SELECT * FROM own_items", true).Rows) != 1 || len(execute("SELECT * FROM forced_items", true).Rows) != 0 {
					t.Fatal("owner and force mismatch")
				}
				check("SELECT * FROM open_items", "granted")
				check("UPDATE ledger SET label='test' WHERE id=1", "rejected")
				execute("BEGIN", true)
				execute("UPDATE ledger SET label='test' WHERE id=1", false)
				check("DELETE FROM ledger WHERE id=1", "filtered")
				execute("BEGIN", true)
				if execute("DELETE FROM ledger WHERE id=1", true).Affected != 0 {
					t.Fatal("restrictive policy did not filter")
				}
				execute("ROLLBACK", true)
				check("INSERT INTO ledger(id,label) VALUES (9,'new')", "conditional")
				execute("BEGIN", true)
				execute("INSERT INTO ledger(id,label) VALUES (9,'new')", false)
			} else {
				check("SELECT * FROM ledger", "granted")
				check("SELECT id FROM access_view", "granted")
				check("INSERT INTO ledger(id,label) VALUES (9,'new')", "granted")
				check("DELETE FROM ledger WHERE id=1", "granted")
				execute("BEGIN", true)
				if execute("DELETE FROM ledger WHERE id=1", true).Affected != 1 {
					t.Fatal("missing inherited DELETE")
				}
				execute("ROLLBACK", true)
			}
			// Evidence belongs to the channel and cannot depend on a live connection.
			s.Close()
			check("SELECT id FROM restricted_columns", "granted")
		})
	}
}

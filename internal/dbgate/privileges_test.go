package dbgate

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPrivilegeColumns(t *testing.T) {
	for _, tc := range []struct {
		sql         string
		read, write []string
	}{
		{`SELECT "Name",count(id) AS n FROM public.items WHERE ok=true GROUP BY "Name" ORDER BY id`, []string{"Name", "id", "ok", "Name", "id"}, nil},
		{"SELECT COUNT(*) FROM items", nil, nil},
		{"SELECT * FROM items", []string{"*"}, nil},
		{"INSERT INTO items(id,name) VALUES(1,'private')", nil, []string{"id", "name"}},
		{"UPDATE items SET label='private', qty=1 WHERE items.id=$1", []string{"id"}, []string{"label", "qty"}},
		{"DELETE FROM items WHERE id=1", []string{"id"}, nil},
	} {
		a, _, ok := Analyze("postgres", tc.sql)
		if !ok || !slices.Equal(a.Read, tc.read) || !slices.Equal(a.Write, tc.write) {
			t.Fatal(tc.sql, a)
		}
		raw, _ := json.Marshal(a)
		if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "label") {
			t.Fatal("raw column payload in action")
		}
	}
}

func TestMySQLPrivilegeScopes(t *testing.T) {
	p := &Privileges{at: time.Now(), mysql: true, objects: map[string]*relationRights{}}
	for _, line := range []string{
		"GRANT USAGE ON *.* TO `u`@`%`",
		"GRANT SELECT ON `other`.* TO `u`@`%`",
		"GRANT INSERT ON `db`.* TO `u`@`%`",
		"GRANT SELECT (`id`, `label`), UPDATE (`label`) ON `db`.`items` TO `u`@`%`",
		"GRANT `other_role`@`%` TO `u`@`%`",
	} {
		if !p.applyMySQL("db", line) {
			t.Fatal(line)
		}
	}
	for sql, want := range map[string]string{
		"SELECT ID FROM items":                   "granted",
		"SELECT id, label FROM items":            "granted",
		"SELECT * FROM items":                    "unknown",
		"SELECT id FROM items WHERE secret=1":    "denied",
		"SELECT id FROM ITEMS":                   "denied",
		"INSERT INTO items(secret) VALUES(1)":    "granted",
		"UPDATE items SET label='hi' WHERE id=1": "granted",
		"DELETE FROM items WHERE id=1":           "denied",
	} {
		a, _, ok := Analyze("mysql", sql)
		if got := AccessResult(a.Operation, p.Project(a)); !ok || got != want {
			t.Error(sql, got)
		}
	}
	for _, line := range []string{"REVOKE DELETE ON `db`.* FROM `u`@`%`", "GRANT ALL PRIVILEGES ON `db%`.* TO `u`@`%`", "GRANT UPDATE (invalid) ON `db`.`items` TO `u`@`%`"} {
		if p.applyMySQL("db", line) {
			t.Fatal("accepted uncertain privileges", line)
		}
	}
	for _, roles := range []string{"unquoted", "`a`@`%`,", "`a`@`%`;", "`a b`@`%`"} {
		if mysqlRoleList.MatchString(roles) {
			t.Error("accepted unrecognized role syntax")
		}
	}
}

func TestRowPolicyComposition(t *testing.T) {
	allow := RowPolicy{Command: "ALL", Permissive: true, Using: "true", Check: "true"}
	dynamic := RowPolicy{Command: "SELECT", Permissive: true, Using: "row"}
	restriction := RowPolicy{Command: "SELECT", Using: "row"}
	deny := RowPolicy{Command: "UPDATE", Using: "true", Check: "false"}
	for _, tc := range []struct {
		op, want string
		rules    []RowPolicy
	}{
		{"SELECT", "filtered", nil},
		{"INSERT", "rejected", nil},
		{"SELECT", "filtered", []RowPolicy{restriction}},
		{"SELECT", "granted", []RowPolicy{dynamic, allow}},
		{"UPDATE", "conditional", []RowPolicy{allow, restriction}},
		{"UPDATE", "rejected", []RowPolicy{allow, deny}},
		{"DELETE", "filtered", []RowPolicy{{Command: "DELETE", Permissive: true, Using: "true"}}},
		{"INSERT", "granted", []RowPolicy{allow, restriction}},
	} {
		f := &AccessFacts{At: time.Now(), Grant: "allow", RLS: "active", Policies: tc.rules}
		if got := AccessResult(tc.op, f); got != tc.want {
			t.Error(tc.op, got, tc.want)
		}
	}
	if AccessResult("SELECT", nil) != "unknown" {
		t.Fatal("missing snapshot")
	}
}

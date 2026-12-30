package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
)

// Only use the two TLS targets provisioned by test/database/smoke.sh.
func databasePrivilegesLab(t *testing.T) (*httptest.Server, portalRequest, *http.Client) {
	t.Helper()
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
	var dest []map[string]any
	var specs []ad.Spec
	for _, p := range []struct{ db, prefix, name string }{{"postgres", "pg", "Журнал операций"}, {"mysql", "my", "Каталог продаж"}} {
		addr := read(p.prefix + ".endpoint")
		dest = append(dest, map[string]any{"protocol": p.db, "target": addr, "database": "lab", "user": "access_demo", "control": true, "ca": filepath.Join(dir, "ca.pem"), "contour": "Лаборатория"})
		specs = append(specs, ad.Spec{Name: p.name, Control: true, Scope: ad.Scope{Protocol: p.db, Target: addr, User: "access_demo", Database: "lab"}})
	}
	fixtures := map[string]any{"destinations": dest, "audit": ad.AuditConfig{Full: false, Deny: []ad.DenyRule{
		{Name: "hold-ledger", Operation: "SELECT", Object: "ledger"},
		{Name: "hold-remove", Operation: "DELETE", Object: "ledger"},
		{Name: "hold-columns", Operation: "SELECT", Object: "restricted_columns"},
	}}}
	srv, request, login, admin, pass := testPortal(t, fixtures, read("pgrights.pass"))
	inv := ad.Inventory{Revision: "initial"}
	for i, p := range specs {
		request(admin, "PUT", "/api/connections", ad.Edit{Revision: inv.Revision, Spec: p, Secret: read([]string{"pgrights.pass", "myrights.pass"}[i])}, 200, &inv)
	}
	var users struct {
		localuser.List
		Targets []ad.LocalTarget
	}
	request(admin, "GET", "/api/users", nil, 200, &users)
	if len(users.Targets) != 2 {
		t.Fatal("two DB targets expected")
	}
	request(admin, "PUT", "/api/users", localuser.Edit{Revision: users.Revision, Username: "operator", Password: pass, Grants: []string{users.Targets[0].ID, users.Targets[1].ID}}, 200, nil)
	user := login("operator", pass)
	var cards []ad.Card
	request(user, "GET", "/api/desktops", nil, 200, &cards)
	if len(cards) != 2 {
		t.Fatal("two cards expected")
	}
	for _, c := range cards {
		path := "/api/desktops/" + c.ID + "/db"
		var web ad.DBAdmission
		request(user, "POST", path, nil, 200, &web)
		q := func(sql string, code int) {
			t.Helper()
			request(user, "POST", path+"/query", map[string]string{"token": web.Token, "sql": sql}, code, nil)
		}
		q("SELECT * FROM ledger", 422)
		q("SELECT id FROM restricted_columns", 422)
		q("SELECT label FROM restricted_columns", 422)
		q("SELECT id FROM access_view", 200)
		q("BEGIN", 200)
		q("DELETE FROM ledger WHERE id=2", 422)
		if c.Protocol == "postgres" {
			q("UPDATE ledger SET label='private-value' WHERE id=1", 422)
			for _, name := range []string{"sealed", "open_items", "own_items", "forced_items"} {
				q("SELECT * FROM "+name, 200)
			}
		} else {
			q("UPDATE ledger SET label='private-value' WHERE id=1", 200)
			q("ROLLBACK", 200)
		}
		request(user, "POST", path+"/close", map[string]string{"token": web.Token}, 204, nil)
	}
	return srv, request, admin
}

func TestDBPortalPrivileges(t *testing.T) {
	_, request, admin := databasePrivilegesLab(t)
	var view ad.SQLConfiguration
	request(admin, "GET", "/api/db-audit/simulation", nil, 200, &view)
	selection := ad.SQLSelection{From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), IncludePrivileges: true}
	for _, a := range view.Assets {
		selection.Plans = append(selection.Plans, ad.SQLPlan{ID: a.ID, Access: "current"})
	}
	draft := ad.SQLDraft{Revision: view.Revision, Rules: []ad.DenyRule{}, Selection: selection}
	run := func() ad.SQLReport {
		t.Helper()
		var r ad.SQLReport
		request(admin, "POST", "/api/db-audit/simulate", draft, 200, &r)
		raw, _ := json.Marshal(r)
		for _, s := range []string{"predicate-private", "private-value", "access_team", "unrelated", "local:operator", "GRANT "} {
			if strings.Contains(string(raw), s) {
				t.Fatal("sensitive input in report", s)
			}
		}
		return r
	}
	r := run()
	if r.Summary.Total != 19 || r.DBResults["granted"] != 8 || r.Gateway.NewAllow != 8 || r.Summary.NewAllow != 4 || r.Summary.Insufficient != 2 || r.DBResults["denied"] != 2 || r.DBResults["conditional"] != 1 || r.DBResults["filtered"] != 3 || r.DBResults["rejected"] != 1 || r.DBResults["indirect"] != 1 || r.DBResults["unknown"] != 0 {
		t.Fatalf("combined %+v gateway %+v DB %+v", r.Summary, r.Gateway, r.DBResults)
	}
	hasColumnTable := false
	for _, e := range r.Examples {
		if e.Object == "public.restricted_columns" && e.Kind == "table" && e.Privileges != nil && e.Privileges.Column {
			hasColumnTable = true
		}
	}
	if !hasColumnTable {
		t.Fatal("missing column-only PostgreSQL relation")
	}
	draft.Selection.IncludePrivileges = false
	if gateway := run(); gateway.Summary.NewAllow != 8 || gateway.Summary.Insufficient != 0 || gateway.Snapshot != r.Snapshot {
		t.Fatal("gateway-only mode changed")
	}
	draft.Selection.IncludePrivileges = true
	for filter, n := range map[string]int{"rls": 6, "bypass": 1, "denied": 2, "filtered": 3, "conditional": 1, "indirect": 1, "unknown": 0} {
		draft.Selection.DBFilter = filter
		result := run()
		if result.Summary.Total != n {
			t.Errorf("%s matched %d expected %d", filter, result.Summary.Total, n)
		}
	}
	draft.Selection.DBFilter = "arbitrary"
	request(admin, "POST", "/api/db-audit/simulate", draft, 422, nil)
}

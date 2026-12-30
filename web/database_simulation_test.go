package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/policy"
)

func checkSQLSimulation(t *testing.T, request portalRequest, admin, user *http.Client, id, protocol string) {
	t.Helper()
	const options = "/api/db-audit/simulation"
	const action = "/api/db-audit/simulate"
	request(user, "GET", options, nil, 403, nil)
	request(user, "POST", action, struct{}{}, 403, nil)
	request(user, "GET", "/db-simulation.js", nil, 403, nil)
	var view ad.SQLConfiguration
	request(admin, "GET", options, nil, 200, &view)
	if len(view.Assets) != 1 || view.Assets[0].ID != id || !view.Assets[0].CanWrite || len(view.Rules) != 1 {
		t.Fatal("incorrect options")
	}
	draft := ad.SQLDraft{Revision: view.Revision,
		Rules:     []ad.DenyRule{{Name: "hide-items", Protocol: protocol, Role: "editor", Database: "lab", User: "local:operator", Operation: "SELECT", Object: "items"}},
		Selection: ad.SQLSelection{From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Plans: []ad.SQLPlan{{ID: id, Access: "write"}}}}
	var r ad.SQLReport
	request(admin, "POST", action, draft, 200, &r)
	if r.Summary.NewAllow < 2 || r.Summary.Added["transaction"] < 1 || r.Summary.NewDeny < 3 || r.Affected != 1 || r.Stale || r.Snapshot == "" {
		t.Fatalf("bad summary %+v", r.Summary)
	}
	raw, _ := json.Marshal(r)
	for _, secret := range []string{"secret-literal", "Маяк", "local:operator", "sql_facts", "params"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("raw journal data leaked")
		}
	}
	table, viewOK, mat, write, failed, native := false, false, false, false, false, false
	for _, e := range r.Examples {
		if e.Stage == "prepare" {
			t.Fatal("preparation counted as execution")
		}
		if e.Kind == "table" && e.Change == policy.NewDeny {
			table = true
			if e.Client == "native" {
				native = true
			}
		}
		if e.Kind == "view" && e.Original == "deny" && e.Change == policy.NewAllow {
			viewOK = true
		}
		if e.Kind == "materialized" && e.Object == "public.items_materialized" {
			mat = true
		}
		if e.Operation == "DELETE" && e.Tx && e.Original == "deny" && e.Change == policy.NewAllow && e.Baseline.Reason == "read-only" {
			write = true
		}
		if e.Object == "hidden_data" && e.Outcome == "error" && e.Original == "allow" && e.Kind == "unknown" {
			failed = true
		}
	}
	if !table || !viewOK || !write || !failed || !native || protocol == "postgres" && !mat {
		t.Fatalf("table=%v view=%v mat=%v write=%v dbError=%v native=%v", table, viewOK, mat, write, failed, native)
	}
	draft.Selection.IncludePrepare = true
	var next ad.SQLReport
	request(admin, "POST", action, draft, 200, &next)
	if next.Prepared == 0 || next.Summary.Total != r.Summary.Total+next.Prepared || next.Snapshot != r.Snapshot {
		t.Fatalf("inconsistent prepared SQL %+v, prepared=%d", next.Summary, next.Prepared)
	}
	draft.Selection.Plans[0].ID = "fake"
	request(admin, "POST", action, draft, 422, nil)
	draft.Revision = "stale"
	request(admin, "POST", action, draft, 409, nil)
	request(admin, "POST", action, map[string]any{"sql": "SELECT 1", "publish": true}, 400, nil)
}

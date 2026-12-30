package web

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
)

// Record a real HTTPS → WebSocket → SSH session through the strict gateway.
// Keep the terminal open while the administrator compares drafts.
func simulationPortal(t *testing.T) (*httptest.Server, portalRequest, *http.Client, chan string) {
	t.Helper()
	commands := make(chan string, 16)
	remotePass := rand.Text()
	target, pin, _ := sshTestServer(t, remotePass, commands)
	pub := map[string]any{
		"destinations": []map[string]any{{"protocol": "ssh", "target": target, "host_key": pin, "control": true, "contour": "Лаборатория"}},
		"ssh_audit":    map[string]any{"reviewers": []string{"local:admin"}, "mode": "controlled", "allow": []string{"id", "uname", "uptime"}, "deny": []string{"uptime"}},
	}
	srv, request, login, admin, pass := testPortal(t, pub, remotePass)
	spec := ad.Spec{Name: "Linux", Scope: ad.Scope{Protocol: "ssh", Target: target, User: "target"}, Auth: "password", Control: true}
	request(admin, "PUT", "/api/connections", ad.Edit{Revision: "initial", Spec: spec, Secret: remotePass}, 200, nil)
	var users struct {
		localuser.List
		Targets []ad.LocalTarget
	}
	request(admin, "GET", "/api/users", nil, 200, &users)
	request(admin, "PUT", "/api/users", localuser.Edit{Revision: users.Revision, Username: "operator", Password: pass, Grants: []string{users.Targets[0].ID}}, 200, nil)
	user := login("operator", pass)
	var cards []ad.Card
	request(user, "GET", "/api/desktops", nil, 200, &cards)
	path := "/api/desktops/" + cards[0].ID + "/ssh"
	var grant ad.SSHAdmission
	request(user, "POST", path, nil, 200, &grant)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+path, &websocket.DialOptions{HTTPClient: user, HTTPHeader: http.Header{"Origin": {srv.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	if err = wsjson.Write(ctx, ws, map[string]any{"token": grant.Token, "cols": 80, "rows": 24}); err != nil {
		t.Fatal(err)
	}
	var ready struct{ Type string }
	if err = wsjson.Read(ctx, ws, &ready); err != nil || ready.Type != "ready" {
		t.Fatal("not ready", err)
	}
	if err = ws.Write(ctx, websocket.MessageBinary, []byte("id -un\runame -s\ruptime\rid --hidden-input\r")); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for strings.Count(output.String(), "mayak> ") < 5 {
		_, chunk, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		output.Write(chunk)
	}
	if len(commands) != 2 || <-commands != "id -un" || <-commands != "uname -s" {
		t.Fatal("unexpected target operations")
	}
	return srv, request, admin, commands
}

func TestSSHSimulationPortal(t *testing.T) {
	_, request, admin, commands := simulationPortal(t)
	var view ad.SSHSettingsView
	request(admin, "GET", settingsPath, nil, 200, &view)
	server := view.Servers[0].SSHServerPolicy
	server.Deny = []string{"id"}
	server.CommandRules = []ad.SSHCommandRule{{Kind: "local", Subject: "local:operator", Allow: []string{"id", "uname", "uptime"}, Deny: []string{}}}
	server.RequireObserver = true
	server.Approval = []string{"uname"}
	draft := ad.SSHSettingsEdit{Enabled: &view.Enabled, Revision: view.Revision, Servers: []ad.SSHServerPolicy{server}}
	contour := "Лаборатория"
	scope := ad.SSHSelection{From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Targets: []string{server.Target}, Contour: &contour}
	const path = "/api/ssh-audit/simulate"
	run := func(code int) ad.SSHReport {
		t.Helper()
		var r ad.SSHReport
		var out any
		if code == 200 {
			out = &r
		}
		request(admin, "POST", path, map[string]any{"draft": draft, "selection": scope}, code, out)
		return r
	}
	r := run(200)
	if r.Summary.Total != 4 || r.Summary.NewAllow != 1 || r.Summary.NewDeny != 1 || r.Summary.Obligations != 1 || r.Summary.Added["approval"] != 1 || r.Summary.Insufficient != 1 || r.Affected != 1 || len(r.Examples) != 4 {
		t.Fatalf("unexpected report %+v", r)
	}
	if r.Examples[3].Command != "" || r.Examples[0].Command != "id -un" {
		t.Fatal("wrong visibility")
	}
	scope.From = scope.From.Add(-24 * time.Hour)
	scope.Until = scope.Until.Add(-24 * time.Hour)
	if run(200).Summary.Total != 0 {
		t.Fatal("wrong period")
	}
	scope.From = scope.Until
	run(422)
	scope.From = scope.Until.Add(-time.Hour)
	contour = "Другой"
	run(422)
	contour = "Лаборатория"
	scope.Targets = []string{"invalid:22"}
	run(422)
	scope.Targets = []string{server.Target, server.Target}
	run(422)
	scope.Targets = []string{server.Target}
	draft.Revision = "stale"
	run(409)
	request(admin, "POST", path, map[string]any{"publish": true}, 400, nil)
	var current ad.SSHSettingsView
	request(admin, "GET", settingsPath, nil, 200, &current)
	if current.Revision != view.Revision || current.Servers[0].Active != 1 || len(commands) != 0 {
		t.Fatal("simulation triggered dispatch, revocation or publication")
	}
}

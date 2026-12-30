package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
)

const settingsPath = "/api/ssh-audit/settings"

func sshSettingsPublisher() map[string]any {
	return map[string]any{"destinations": []map[string]any{
		{"protocol": "ssh", "target": "127.0.0.1:22", "control": true, "host_key": "SHA256:" + strings.Repeat("A", 43)},
		{"protocol": "ssh", "target": "127.0.0.1:2222", "control": true, "host_key": "SHA256:" + strings.Repeat("B", 42) + "A"},
	}}
}

func TestSSHAuditEditorAndObserver(t *testing.T) {
	srv, request, login, admin, password := testPortal(t, sshSettingsPublisher(), rand.Text())
	var users localuser.List
	request(admin, "GET", "/api/users", nil, 200, &users)
	request(admin, "PUT", "/api/users", localuser.Edit{Revision: users.Revision, Username: "reader", Password: password}, 200, nil)
	reader := login("reader", password)
	const inbox = "/api/ssh-audit/notices"
	const delivery = "/api/ssh-audit/delivery"
	request(reader, "GET", delivery, nil, 403, nil)
	request(reader, "POST", delivery, ad.SSHContactEdit{Action: "start", Channel: "email"}, 403, nil)
	request(reader, "GET", inbox, nil, 403, nil)
	request(reader, "GET", "/ssh-notices.js", nil, 403, nil)
	request(reader, "GET", settingsPath, nil, 403, nil)
	request(reader, "GET", "/api/ssh-audit", nil, 403, nil)
	request(reader, "PUT", settingsPath, struct{}{}, 403, nil)
	request(admin, "GET", "/ssh-settings.js", nil, 200, nil)
	var view ad.SSHSettingsView
	request(admin, "GET", settingsPath, nil, 200, &view)
	if view.Revision == "" || view.Enabled || view.Required || len(view.Servers) != 2 || len(view.Candidates) != 2 || len(view.Operations) < 10 {
		t.Fatal("incorrect initial SSH settings")
	}
	on := true
	change := ad.SSHSettingsEdit{Revision: view.Revision, Enabled: &on, Servers: []ad.SSHServerPolicy{
		{Target: view.Servers[0].Target, Reviewers: []string{"local:reader"}, Groups: []string{}, CommandRules: []ad.SSHCommandRule{}, Policy: sshgate.Policy{Mode: "interactive", Allow: []string{}, Deny: []string{}, Alert: []string{"sudo"}}},
		{Target: view.Servers[1].Target, Reviewers: []string{"local:reader"}, Groups: []string{}, CommandRules: []ad.SSHCommandRule{}, Policy: sshgate.Policy{Mode: "controlled", Allow: []string{"id", "uname"}, Deny: []string{"uname"}, Alert: []string{}}},
	}}
	for i := range change.Servers {
		s := &change.Servers[i]
		s.Catalog = s.Catalog.Complete(s.Allow)
		s.Approval = []string{}
	}
	// Settings writes must use the authenticated HTTPS origin.
	req, err := http.NewRequestWithContext(t.Context(), "PUT", srv.URL+settingsPath, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://other.invalid")
	res, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("cross-origin write reached editor", res.StatusCode)
	}
	request(admin, "PUT", settingsPath, map[string]any{"revision": view.Revision, "host_key": "ignored"}, 400, nil)
	for _, name := range []string{"unknown", "local:missing", "reader"} {
		bad := change
		bad.Servers = append([]ad.SSHServerPolicy{}, change.Servers...)
		bad.Servers[0].Reviewers = []string{name}
		request(admin, "PUT", settingsPath, bad, 422, nil)
	}
	// A stale client must never silently erase per-user restrictions or
	// restore default access by omitting the mandatory-rule flag.
	change.Servers[1].RequireCommandRule = true
	change.Servers[1].CommandRules = []ad.SSHCommandRule{
		{Kind: "local", Subject: "local:admin", Allow: []string{"id"}, Deny: []string{"uname"}},
	}
	for _, key := range []string{"commandRules", "requireCommandRule", "catalog", "requireObserver", "chatApproval", "approval"} {
		raw, _ := json.Marshal(change)
		var incomplete map[string]any
		if err := json.Unmarshal(raw, &incomplete); err != nil {
			t.Fatal(err)
		}
		delete(incomplete["servers"].([]any)[1].(map[string]any), key)
		request(admin, "PUT", settingsPath, incomplete, 422, nil)
	}
	request(reader, "PUT", settingsPath, change, 403, nil)
	request(reader, "POST", "/api/ssh-audit/simulate", struct{}{}, 403, nil)
	request(admin, "PUT", settingsPath, change, 200, &view)
	if !view.Servers[1].RequireCommandRule || len(view.Servers[1].CommandRules) != 1 || view.Servers[1].CommandRules[0].Subject != "local:admin" || view.Servers[0].RequireCommandRule || len(view.Servers[0].CommandRules) != 0 {
		t.Fatal("command restrictions not scoped to the selected server")
	}
	if !view.Enabled || view.Servers[1].Mode != "controlled" || len(view.Servers[1].Deny) != 1 || view.Servers[1].Deny[0] != "uname" || view.Revision == change.Revision {
		t.Fatal("server policy not updated")
	}
	request(admin, "PUT", settingsPath, change, 409, nil)

	// A live local login gains and loses only the read-only SSH permission.
	var summary ad.SSHAuditSummary
	request(reader, "GET", "/api/ssh-audit", nil, 200, &summary)
	if !summary.Full || summary.Manage || summary.CanStop || len(summary.Sessions) != 0 {
		t.Fatal("incorrect observer rights or leaked administrative history")
	}
	var management ad.SSHAuditSummary
	request(admin, "GET", "/api/ssh-audit", nil, 200, &management)
	if len(management.Sessions) != 1 || management.Sessions[0].Kind != "policy" {
		t.Fatal("missing policy history")
	}
	history := "/api/ssh-audit/" + management.Sessions[0].Session
	request(reader, "GET", history, nil, 404, nil)
	request(reader, "POST", history+"/stop", struct{}{}, 403, nil)
	request(reader, "POST", history+"/review", ad.SSHReviewAction{Action: "prepare"}, 404, nil)
	for _, path := range []string{settingsPath, "/ssh-settings.js", "/ssh-simulation.js", "/api/users", "/api/connections", "/api/db-audit", "/db-audit.js"} {
		request(reader, "GET", path, nil, 403, nil)
	}
	request(reader, "PUT", settingsPath, change, 403, nil)
	request(reader, "GET", "/ssh-audit.js", nil, 200, nil)
	request(reader, "GET", "/ssh-notices.js", nil, 200, nil)
	request(admin, "GET", inbox, nil, 403, nil)
	request(admin, "GET", delivery, nil, 404, nil)
	var channels ad.SSHChannels
	request(reader, "GET", delivery, nil, 200, &channels)
	if channels.Channels == nil || len(channels.Channels) > 0 {
		t.Fatal("delivery enabled without server configuration")
	}
	request(reader, "POST", delivery, ad.SSHContactEdit{Action: "start", Channel: "email"}, 404, nil)
	request(reader, "POST", delivery, map[string]string{"token_file": "ignored"}, 400, nil)
	request(reader, "GET", delivery+"/"+strings.Repeat("a", 32), nil, 404, nil)
	const routes = "/api/ssh-notifications"
	for _, path := range []string{routes, "/ssh-delivery.js"} {
		request(reader, "GET", path, nil, 403, nil)
	}
	request(reader, "POST", routes+"/test", struct{}{}, 403, nil)
	request(reader, "PUT", routes, struct{}{}, 403, nil)
	request(admin, "GET", "/ssh-delivery.js", nil, 200, nil)
	var cfg ad.DeliveryView
	request(admin, "GET", routes, nil, 200, &cfg)
	if cfg.Revision == "" || len(cfg.Channels) != 0 {
		t.Fatal("expected empty server settings")
	}
	request(admin, "PUT", routes, map[string]string{"password_file": "/invalid"}, 400, nil)
	draft := ad.DeliveryEdit{Revision: cfg.Revision, Portal: "https://portal.example", Channel: "email", Address: "smtp.example:587", From: "test@example.org", Enabled: &on}
	request(admin, "POST", routes+"/test", draft, 422, nil)
	request(admin, "PUT", routes, draft, 200, &cfg)
	request(admin, "PUT", routes, draft, 409, nil)
	channels = ad.SSHChannels{}
	request(reader, "GET", delivery, nil, 200, &channels)
	if len(channels.Channels) != 1 || channels.Channels[0].Channel != "email" {
		t.Fatal("not enabled immediately")
	}
	var snapshot sshNoticePage
	request(reader, "GET", inbox, nil, 200, &snapshot)
	if snapshot.Profile != "local:reader" || snapshot.Notices == nil || len(snapshot.Notices) != 0 || snapshot.Now.IsZero() {
		t.Fatal("initial inbox")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	stream, err := http.NewRequestWithContext(ctx, "GET", srv.URL+inbox, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream.Header.Set("Accept", "text/event-stream")
	feed, err := reader.Do(stream)
	if err != nil {
		t.Fatal(err)
	}
	defer feed.Body.Close()
	if feed.StatusCode != 200 || feed.Header.Get("Cache-Control") != "no-store" || feed.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("unexpected notice stream", feed.StatusCode)
	}
	events := bufio.NewScanner(feed.Body)
	if !events.Scan() || !strings.HasPrefix(events.Text(), "data: ") || !strings.Contains(events.Text(), `"notices":[]`) || !events.Scan() || events.Text() != "" {
		t.Fatal("no initial snapshot", events.Err())
	}
	var cards []ad.Card
	request(reader, "GET", "/api/desktops", nil, 200, &cards)
	if len(cards) != 0 {
		t.Fatal("observation granted a terminal")
	}
	page, err := reader.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(page.Body)
	page.Body.Close()
	if !bytes.Contains(body, []byte(`data-account="local:reader"`)) || !bytes.Contains(body, []byte(`src="/ssh-notices.js"`)) {
		t.Fatal("notice client or profile missing")
	}
	if err != nil || !bytes.Contains(body, []byte(`src="/ssh-audit.js"`)) || bytes.Contains(body, []byte(`src="/ssh-settings.js"`)) || bytes.Contains(body, []byte(`src="/db-audit.js"`)) {
		t.Fatal("incorrect scripts for read-only observer")
	}
	request(admin, "GET", "/api/ssh-audit", nil, 200, &summary)
	if summary.Full || !summary.Manage || !summary.CanStop {
		t.Fatal("management rights granted terminal contents")
	}
	change.Revision = view.Revision
	for i := range change.Servers {
		change.Servers[i].Reviewers = []string{"local:admin"}
	}
	request(admin, "PUT", settingsPath, change, 200, &view)
	request(reader, "GET", "/api/ssh-audit", nil, 403, nil)
	if !events.Scan() || events.Text() != "event: revoked" {
		t.Fatal("live notice stream survived revocation", events.Err())
	}
	request(reader, "GET", inbox, nil, 403, nil)
	request(reader, "GET", history, nil, 403, nil)
	request(reader, "GET", "/ssh-audit.js", nil, 403, nil)
}

func TestSSHDeploymentLimitsEditors(t *testing.T) {
	pub := sshSettingsPublisher()
	pub["ssh_audit"] = map[string]any{"managers": []string{"local:security"}, "reviewers": []string{"local:admin"}}
	_, request, _, admin, _ := testPortal(t, pub, rand.Text())
	request(admin, "GET", "/api/ssh-notifications", nil, 403, nil)
	request(admin, "POST", "/api/ssh-notifications/test", struct{}{}, 403, nil)
	request(admin, "PUT", "/api/ssh-notifications", struct{}{}, 403, nil)
	request(admin, "GET", settingsPath, nil, 403, nil)
	request(admin, "PUT", settingsPath, struct{}{}, 403, nil)
	request(admin, "POST", "/api/ssh-audit/simulate", struct{}{}, 403, nil)
	var summary ad.SSHAuditSummary
	request(admin, "GET", "/api/ssh-audit", nil, 200, &summary)
	if !summary.Full || summary.Manage || !summary.CanStop {
		t.Fatal("policy manager and reviewer roles not separated")
	}
}

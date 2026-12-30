package web

import (
	"bytes"
	"context"
	"image/jpeg"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/localuser"
)

// Optional real-image test for test/database/smoke.sh. The only SQL comes
// from key events on the isolated X display, never from a direct query API.
func TestDBPortalDBeaver(t *testing.T) {
	dir, image := os.Getenv("MAYAK_DB_TEST_DIR"), os.Getenv("MAYAK_DBEAVER_IMAGE")
	if dir == "" || image == "" {
		t.Skip("requires disposable database lab and rootless DBeaver image")
	}
	tool := func(name string) string {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := dbeaver.Config{Image: image, Podman: tool("podman"), FFmpeg: tool("ffmpeg")}
	for protocol, prefix := range map[string]string{"postgres": "pg", "mysql": "my"} {
		t.Run(protocol, func(t *testing.T) {
			read := func(name string) string {
				data, err := os.ReadFile(filepath.Join(dir, prefix+name))
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(data))
			}
			target, secret := read(".endpoint"), read("reader.pass")
			publisher := map[string]any{
				"audit":        ad.AuditConfig{Full: true, Reviewers: []string{"local:admin"}},
				"dbeaver":      cfg,
				"destinations": []map[string]any{{"protocol": protocol, "target": target, "database": "lab", "user": "analyst", "ca": filepath.Join(dir, "ca.pem")}},
			}
			srv, request, login, admin, pass := testPortal(t, publisher, secret)
			spec := ad.Spec{Name: "Reports", Scope: ad.Scope{Protocol: protocol, Target: target, Database: "lab", User: "analyst"}}
			request(admin, "PUT", "/api/connections", ad.Edit{Revision: "initial", Spec: spec, Secret: secret}, 200, nil)
			var list struct {
				localuser.List
				Targets []ad.LocalTarget
			}
			request(admin, "GET", "/api/users", nil, 200, &list)
			request(admin, "PUT", "/api/users", localuser.Edit{Revision: list.Revision, Username: "operator", Password: pass, Grants: []string{list.Targets[0].ID}}, 200, nil)
			user := login("operator", pass)
			var cards []ad.Card
			request(user, "GET", "/api/desktops", nil, 200, &cards)
			if len(cards) != 1 || !cards[0].DBeaver || cards[0].Native {
				t.Fatal("missing desktop")
			}
			path := "/api/desktops/" + cards[0].ID + "/db/dbeaver"
			ctx, cancel := context.WithTimeout(t.Context(), 115*time.Second)
			defer cancel()
			c, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+path, &websocket.DialOptions{HTTPClient: user, HTTPHeader: http.Header{"Origin": {srv.URL}}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			c.SetReadLimit(4 << 20)
			write := func(v any) {
				if err := wsjson.Write(ctx, c, v); err != nil {
					t.Fatal(err)
				}
			}
			write(map[string]any{"type": "start", "consent": true})
			var status struct{ Type string }
			if wsjson.Read(ctx, c, &status) != nil || status.Type != "status" {
				t.Fatal("not starting")
			}
			var id string
			events := func() []dbaudit.Event {
				if id == "" {
					var summary ad.DBAuditSummary
					request(admin, "GET", "/api/db-audit", nil, 200, &summary)
					for _, s := range summary.Sessions {
						if s.Client == "dbeaver" {
							id = s.Session
						}
					}
					if id == "" {
						t.Fatal("no desktop in audit")
					}
				}
				var page struct{ Events []dbaudit.Event }
				request(admin, "GET", "/api/db-audit/"+id, nil, 200, &page)
				return page.Events
			}
			var connected time.Time
			sent := false
			for i := 0; ; i++ {
				kind, frame, err := c.Read(ctx)
				if err != nil || kind != websocket.MessageBinary {
					t.Fatal("desktop closed without query result", err)
				}
				if i%2 != 0 {
					continue
				}
				img, err := jpeg.DecodeConfig(bytes.NewReader(frame))
				if err != nil || img.Width != 1280 || img.Height != 800 {
					t.Fatal("invalid desktop frame")
				}
				logins, rows := 0, 0
				for _, e := range events() {
					if e.Kind == "login" && e.Status == "ok" {
						logins++
					}
					if e.Kind == "reply" && e.Status == "ok" && bytes.Contains(e.Data, []byte("Маяк")) {
						rows = e.Rows
					}
				}
				if sent && rows == 3 {
					break
				}
				if logins >= 2 && connected.IsZero() {
					connected = time.Now()
				}
				if connected.IsZero() || time.Since(connected) < 4*time.Second || sent {
					continue
				}
				sent = true
				for _, action := range []string{"down", "up"} {
					write(dbeaver.Input{Type: action, X: 504, Y: 164, Button: 1})
				}
				key := func(code string) {
					for _, action := range []string{"keyDown", "keyUp"} {
						write(dbeaver.Input{Type: action, Code: code})
					}
				}
				for _, r := range "SELECT NAME FROM ITEMS ORDER BY ID" {
					code := "Key" + string(r)
					if r == ' ' {
						code = "Space"
					}
					key(code)
					time.Sleep(time.Millisecond * 45)
				}
				key("Escape")
				write(dbeaver.Input{Type: "keyDown", Code: "ControlLeft"})
				key("Enter")
				write(dbeaver.Input{Type: "keyUp", Code: "ControlLeft"})
			}
			request(admin, "POST", "/api/db-audit/"+id+"/stop", struct{}{}, 204, nil)
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(150 * time.Millisecond) {
				page := events()
				if len(page) > 0 && page[len(page)-1].Kind == "close" {
					var inputs, video int
					for _, e := range page {
						if e.Kind == "input" && len(e.Data) > 0 {
							inputs++
						}
						if e.Kind == "video" && e.Status == "ok" && e.MS > 0 {
							video++
						}
					}
					if inputs < 70 || video != 1 {
						t.Fatal("incomplete audit", inputs, video)
					}
					break
				}
				if time.Now().After(end) {
					t.Fatal("missing finalization")
				}
			}
			path = "/api/db-audit/" + id + "/video"
			request(user, "GET", path, nil, 403, nil)
			request(admin, "GET", path, nil, 200, nil)
		})
	}
}

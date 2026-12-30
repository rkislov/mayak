package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image/jpeg"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/dbgate"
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
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			c, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+path, &websocket.DialOptions{HTTPClient: user, HTTPHeader: http.Header{"Origin": {srv.URL}}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			c.SetReadLimit(4 << 20)
			write := func(v any) {
				t.Helper()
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
			// Read continuously, including while typing. Otherwise the server
			// cannot drain its input queue while blocked on a large desktop frame.
			var connectionY atomic.Int32
			stopped := make(chan error, 1)
			go func() {
				for {
					kind, frame, err := c.Read(ctx)
					if err != nil {
						stopped <- err
						return
					}
					img, err := jpeg.Decode(bytes.NewReader(frame))
					if kind != websocket.MessageBinary || err != nil || img.Bounds().Dx() != 1280 || img.Bounds().Dy() != 800 {
						stopped <- errors.New("invalid desktop frame")
						return
					}
					// The toolbar wraps during startup on some machines. Locate the
					// green connection badge in the actual frame, not the search box.
					for _, y := range []int32{189, 220} {
						green := 0
						for dy := -3; dy <= 7; dy++ {
							for x := 26; x < 37; x++ {
								r, g, b, _ := img.At(x, int(y)+dy).RGBA()
								if g > r+20*257 && g > b+20*257 {
									green++
								}
							}
						}
						if green >= 5 {
							connectionY.Store(y)
						}
					}
				}
			}()
			await := func(label string, match func(string, dbgate.Result) bool) {
				t.Helper()
				tick := time.NewTicker(400 * time.Millisecond)
				defer tick.Stop()
				start := time.Now()
				for {
					select {
					case <-ctx.Done():
						t.Fatal("timeout waiting for", label)
					case err := <-stopped:
						t.Fatal("desktop closed waiting for", label, err)
					case <-tick.C:
					}
					if label != "current" && time.Since(start) > 30*time.Second {
						t.Fatal("no reply for", label)
					}
					pending := map[uint32]string{}
					for _, e := range events() {
						if e.Kind == "client" {
							var data struct{ Metadata dbgate.MetadataRequest }
							if json.Unmarshal(e.Data, &data) == nil {
								pending[e.Channel] = data.Metadata.Kind
							}
						}
						if e.Kind == "reply" {
							var result dbgate.Result
							if e.Status == "ok" && json.Unmarshal(e.Data, &result) == nil && match(pending[e.Channel], result) {
								t.Log("verified", label)
								return
							}
							delete(pending, e.Channel)
						}
					}
				}
			}
			metadata := func(name string, minRows int) {
				t.Helper()
				await(name, func(kind string, r dbgate.Result) bool {
					return kind == name && r.Tag == "METADATA" && len(r.Rows) >= minRows
				})
			}
			click := func(x, y int) {
				write(dbeaver.Input{Type: "move", X: x, Y: y})
				time.Sleep(90 * time.Millisecond)
				write(dbeaver.Input{Type: "down", X: x, Y: y, Button: 1})
				time.Sleep(70 * time.Millisecond)
				write(dbeaver.Input{Type: "up", X: x, Y: y, Button: 1})
			}
			metadata("current", 1)
			time.Sleep(4 * time.Second)
			key := func(code string) {
				for _, action := range []string{"keyDown", "keyUp"} {
					write(dbeaver.Input{Type: action, Code: code})
				}
			}
			// The analyst has one catalog, schema and table. Use keyboard
			// expansion so we don't depend on the GTK arrow hitboxes. F5 asks
			// the generic driver for metadata across the selected schema.
			y := int(connectionY.Load())
			if y == 0 {
				t.Fatal("no connected database in navigator")
			}
			click(74, y)
			for i := 0; i < 7; i++ {
				time.Sleep(850 * time.Millisecond)
				key("ArrowRight")
			}
			metadata("schemas", 1)
			metadata("tables", 2)
			time.Sleep(time.Second)
			key("F5")
			metadata("columns", 2)
			metadata("primary", 1)
			metadata("indexes", 1)
			time.Sleep(time.Second)
			click(504, 164)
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
			await("SQL result", func(_ string, r dbgate.Result) bool {
				return len(r.Rows) == 3 && len(r.Rows[0]) == 1 && r.Rows[0][0] != nil && *r.Rows[0][0] == "Маяк"
			})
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

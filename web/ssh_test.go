package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate/operation"
	"golang.org/x/crypto/ssh"
)

// A single pinned, password-protected test PTY. It echoes bytes without
// executing anything on the test host.
func sshEcho(t *testing.T, password string) (string, string, <-chan struct{}) {
	return sshTestServer(t, password, nil)
}

// With an operation sink, accept only the gateway's fixed executor request.
// The responder returns fixture bytes and never starts a local process.
func sshTestServer(t *testing.T, password string, commands chan<- string) (string, string, <-chan struct{}) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() != "target" || string(p) != password {
			return nil, errors.New("wrong credentials")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(15 * time.Second))
		server, channels, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(reqs)
		next, ok := <-channels
		if !ok || next.ChannelType() != "session" {
			return
		}
		ch, requests, err := next.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for req := range requests {
			if commands != nil {
				var exec struct{ Command string }
				if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil || exec.Command != operation.Executor {
					req.Reply(false, nil)
					continue
				}
				req.Reply(true, nil)
				io.WriteString(ch, operation.Greeting)
				scanner := bufio.NewScanner(ch)
				for scanner.Scan() {
					commands <- scanner.Text()
					if operation.WriteResult(ch, 0, []byte("fixture result\n")) != nil {
						return
					}
				}
				return
			}
			switch req.Type {
			case "pty-req":
				req.Reply(true, nil)
			case "shell":
				req.Reply(true, nil)
				go io.Copy(ch, ch)
			case "window-change":
				var size struct{ Cols, Rows, W, H uint32 }
				if ssh.Unmarshal(req.Payload, &size) == nil {
					fmt.Fprintf(ch, "%dx%d", size.Cols, size.Rows)
				}
			default:
				req.Reply(false, nil)
			}
		}
	}()
	return l.Addr().String(), ssh.FingerprintSHA256(host.PublicKey()), done
}

func TestLocalPortalSSH(t *testing.T)   { testPortalSSH(t, false) }
func TestSSHAuditObserver(t *testing.T) { testPortalSSH(t, true) }

func testPortalSSH(t *testing.T, recorded bool) {
	t.Helper()
	remotePass := rand.Text()
	target, pin, disconnected := sshEcho(t, remotePass)
	pub := map[string]any{"destinations": []map[string]any{
		{"protocol": "ssh", "target": target, "host_key": pin, "control": true},
	}}
	if recorded {
		pub["ssh_audit"] = map[string]any{"reviewers": []string{"local:admin"}, "alert": []string{"uname"}}
	}
	srv, request, login, admin, userPass := testPortal(t, pub, remotePass)
	request(admin, "GET", "/api/directory", nil, 403, nil)
	spec := ad.Spec{Name: "Linux", Scope: ad.Scope{Protocol: "ssh", Target: target, User: "target"}, Auth: "password", Control: true}
	request(admin, "PUT", "/api/connections", ad.Edit{Revision: "initial", Spec: spec, Secret: remotePass}, 200, nil)
	var cards []ad.Card
	request(admin, "GET", "/api/desktops", nil, 200, &cards)
	if len(cards) != 0 {
		t.Fatal("administration alone granted a terminal")
	}
	var list struct {
		localuser.List
		Targets []ad.LocalTarget
	}
	request(admin, "GET", "/api/users", nil, 200, &list)
	if len(list.Targets) != 1 {
		t.Fatal("missing local target")
	}
	edit := localuser.Edit{Revision: list.Revision, Username: "operator", Password: userPass, Grants: []string{list.Targets[0].ID}}
	request(admin, "PUT", "/api/users", edit, 200, &list)
	user := login("operator", userPass)
	for _, path := range []string{"/api/directory", "/api/users", "/api/connections"} {
		request(user, "GET", path, nil, 403, nil)
	}
	request(user, "GET", "/api/desktops", nil, 200, &cards)
	if len(cards) != 1 || cards[0].Recording != recorded || cards[0].Controlled || !cards[0].Available || !cards[0].Control || cards[0].Native {
		t.Fatal("unexpected SSH card")
	}
	path := "/api/desktops/" + cards[0].ID + "/ssh"
	request(admin, "POST", path, nil, 404, nil)
	request(user, "POST", path+"/native", nil, 404, nil)
	var grant ad.SSHAdmission
	request(user, "POST", path, nil, 200, &grant)
	request(user, "POST", path, nil, 409, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dial := func(origin string) *websocket.Conn {
		t.Helper()
		ws, res, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+path, &websocket.DialOptions{HTTPClient: user, HTTPHeader: http.Header{"Origin": {origin}}})
		if origin != srv.URL {
			if err == nil || res == nil || res.StatusCode != 403 {
				t.Fatal("unexpected cross-origin response")
			}
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.CloseNow() })
		if err := wsjson.Write(ctx, ws, map[string]any{"token": grant.Token, "cols": 80, "rows": 24}); err != nil {
			t.Fatal(err)
		}
		return ws
	}
	dial("https://other.invalid")
	ws := dial(srv.URL)
	event := func(conn *websocket.Conn, want string) {
		t.Helper()
		var msg struct{ Type string }
		if err := wsjson.Read(ctx, conn, &msg); err != nil || msg.Type != want {
			t.Fatalf("event %q, want %q (%v)", msg.Type, want, err)
		}
	}
	event(ws, "ready")
	event(dial(srv.URL), "error") // replay on the same cookie
	expect := func(want string) {
		t.Helper()
		var data []byte
		for len(data) < len(want) {
			kind, p, err := ws.Read(ctx)
			if err != nil || kind != websocket.MessageBinary {
				t.Fatalf("expected binary terminal output (%v)", err)
			}
			data = append(data, p...)
		}
		if string(data) != want {
			t.Fatal("wrong terminal output")
		}
	}
	input := "Маяк\x03"
	if recorded {
		input = "uname -s\r\n"
	}
	if err := ws.Write(ctx, websocket.MessageBinary, []byte(input)); err != nil {
		t.Fatal(err)
	}
	expect(input)
	if err := wsjson.Write(ctx, ws, size{Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	expect("120x40")
	if recorded {
		const api = "/api/ssh-audit"
		var summary ad.SSHAuditSummary
		request(user, "GET", api, nil, 403, nil)
		request(admin, "GET", api, nil, 200, &summary)
		if !summary.Full || len(summary.Active) != 1 || len(summary.Alerts) != 1 || len(summary.Sessions) != 1 {
			t.Fatal("expected a single active session and observation alert")
		}
		id := summary.Active[0]
		alert := summary.Alerts[0]
		if alert.Session != id || alert.Rule != "uname" || alert.Status != "guessed" || len(alert.Data) != 0 || alert.User != "local:operator" || alert.Source != "127.0.0.1" || alert.Client != "web" || alert.Role != "target" || !strings.HasPrefix(alert.Policy, "interactive-") {
			t.Fatal("incorrect or unsafe alert")
		}
		path := api + "/" + id
		request(user, "GET", path, nil, 403, nil)
		request(user, "POST", path+"/stop", struct{}{}, 403, nil)
		request(admin, "GET", path+"?after=-1", nil, 400, nil)
		request(admin, "GET", api+"/unknown", nil, 404, nil)
		request(admin, "GET", "/api/db-audit/"+id, nil, 404, nil)
		var page struct {
			Events []dbaudit.Event
			More   bool
		}
		request(admin, "GET", path, nil, 200, &page)
		if page.More || len(page.Events) < 6 || page.Events[0].Kind != "open" {
			t.Fatal("missing initial recording")
		}
		var out bytes.Buffer
		var resize, command bool
		for i, e := range page.Events {
			if e.Seq != int64(i+1) || e.Session != id || e.Connection != cards[0].ID || bytes.Contains(e.Data, []byte(grant.Token)) {
				t.Fatal("invalid sequence, binding or admission leak")
			}
			if e.Data == nil {
				continue
			}
			var data struct {
				Bytes      []byte
				Cols, Rows int
				Command    string
			}
			if err := json.Unmarshal(e.Data, &data); err != nil {
				t.Fatal(err)
			}
			switch e.Kind {
			case "output":
				out.Write(data.Bytes)
			case "resize":
				resize = resize || data.Cols == 120 && data.Rows == 40
			case "command":
				command = data.Command == "uname -s" && e.Alert
			case "input":
				if len(data.Bytes) > 0 || data.Command != "" {
					t.Fatal("raw keystrokes in input log")
				}
			}
		}
		if out.String() != input+"120x40" || !command || !resize {
			t.Fatal("recording differs from web terminal")
		}
		after := fmt.Sprint(page.Events[len(page.Events)-1].Seq)
		request(admin, "GET", path+"?after="+after, nil, 200, &page)
		if len(page.Events) != 0 || page.More {
			t.Fatal("poll repeated frames")
		}
		request(admin, "POST", path+"/stop", struct{}{}, 204, nil)
		event(ws, "error")
		select {
		case <-disconnected:
		case <-ctx.Done():
			t.Fatal("target survived admin stop")
		}
		request(admin, "GET", path+"?after="+after, nil, 200, &page)
		if len(page.Events) < 2 || page.Events[0].Kind != "stop" || !strings.Contains(page.Events[0].Message, "local:admin") || page.Events[len(page.Events)-1].Status != "stopped" {
			t.Fatal("stop not journalled")
		}
		request(admin, "GET", api, nil, 200, &summary)
		if len(summary.Active) != 0 || len(summary.Sessions) != 2 {
			t.Fatal("inspection journal or closure missing")
		}
		request(admin, "POST", path+"/stop", struct{}{}, 404, nil)
		return
	}
	for _, u := range list.Users {
		if u.Username == edit.Username {
			edit.ID = u.ID
		}
	}
	edit.Revision, edit.Password, edit.Disabled = list.Revision, "", true
	request(admin, "PUT", "/api/users", edit, 200, nil)
	request(user, "GET", "/api/desktops", nil, 401, nil)
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("target survived account deactivation")
	}
	event(ws, "error")
}

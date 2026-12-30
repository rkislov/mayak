package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/rkislov/mayak/internal/localuser"
	"golang.org/x/crypto/ssh"
)

// A single pinned, password-protected test PTY. It echoes bytes without
// executing anything on the test host.
func sshEcho(t *testing.T, password string) (string, string, <-chan struct{}) {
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

func TestLocalPortalSSH(t *testing.T) {
	remotePass := rand.Text()
	target, pin, disconnected := sshEcho(t, remotePass)
	srv, request, login, admin, userPass := testPortal(t, map[string]any{"destinations": []map[string]any{
		{"protocol": "ssh", "target": target, "host_key": pin, "control": true},
	}}, remotePass)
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
	if len(cards) != 1 || !cards[0].Available || !cards[0].Control || cards[0].Native {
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
	const input = "Маяк\x03"
	if err := ws.Write(ctx, websocket.MessageBinary, []byte(input)); err != nil {
		t.Fatal(err)
	}
	expect(input)
	if err := wsjson.Write(ctx, ws, size{Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	expect("120x40")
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

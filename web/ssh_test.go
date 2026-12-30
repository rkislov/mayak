package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/webauth"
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
	dir := t.TempDir()
	users, key, catalog := filepath.Join(dir, "users.json"), filepath.Join(dir, "key"), filepath.Join(dir, "catalog.json")
	adminPass, userPass, remotePass := rand.Text(), rand.Text(), rand.Text()
	if err := localuser.Init(users, "admin", adminPass); err != nil {
		t.Fatal(err)
	}
	target, pin, disconnected := sshEcho(t, remotePass)
	data, err := json.Marshal(map[string]any{
		"state_dir": filepath.Join(dir, "state"),
		"publisher": map[string]any{"key_file": key, "destinations": []map[string]any{
			{"protocol": "ssh", "target": target, "host_key": pin, "control": true},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(catalog, data, 0600); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	if err = os.WriteFile(key, secret, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := ad.OpenManager(catalog, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	cfg := webauth.Config{Host: "127.0.0.1", Local: users, Directory: catalog}
	s, err := cfg.Open(srv.Listener.Addr().(*net.TCPAddr).Port, false, tls.Certificate{Leaf: &x509.Certificate{IPAddresses: []net.IP{net.ParseIP(cfg.Host)}}})
	if err != nil {
		t.Fatal(err)
	}
	m.Local, s.Directory, s.LoginPage = s.Local, m, LoginPage
	b := &ad.Broker{Directory: m}
	t.Cleanup(b.Close)
	srv.Config.Handler = s.Protect(WithDirectory(Preview(dir, ""), b))
	srv.StartTLS()

	request := func(c *http.Client, method, path string, body any, status int, out any) {
		t.Helper()
		typ, payload := "application/json", []byte{}
		if form, ok := body.(url.Values); ok {
			typ, payload = "application/x-www-form-urlencoded", []byte(form.Encode())
		} else if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", typ)
		req.Header.Set("Origin", srv.URL)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, status)
		}
		data, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		for _, hidden := range []string{userPass, adminPass, remotePass, "$2a$"} {
			if bytes.Contains(data, []byte(hidden)) {
				t.Fatalf("sensitive data in %s", path)
			}
		}
		if out != nil {
			if err := json.Unmarshal(data, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	login := func(name, pass string) *http.Client {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Transport: srv.Client().Transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		request(c, "POST", "/login", url.Values{"username": {name}, "password": {pass}}, 303, nil)
		return c
	}
	admin := login("admin", adminPass)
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

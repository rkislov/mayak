package web

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/webauth"
)

type portalRequest func(*http.Client, string, string, any, int, any)
type portalLogin func(string, string) *http.Client

func testPortal(t *testing.T, publisher map[string]any, remotePass string) (*httptest.Server, portalRequest, portalLogin, *http.Client, string) {
	t.Helper()
	return testPortalWithMenu(t, publisher, remotePass, nil)
}

func testPortalWithMenu(t *testing.T, publisher map[string]any, remotePass string, menu *ad.SSHConfig) (*httptest.Server, portalRequest, portalLogin, *http.Client, string) {
	t.Helper()
	dir := t.TempDir()
	users, key, catalog := filepath.Join(dir, "users.json"), filepath.Join(dir, "key"), filepath.Join(dir, "catalog.json")
	adminPass, userPass := rand.Text(), rand.Text()
	if err := localuser.Init(users, "admin", adminPass); err != nil {
		t.Fatal(err)
	}

	var reserved net.Listener
	if menu != nil {
		// Keep the port reserved until the HTTPS server has its own listener.
		var err error
		reserved, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reserved.Close() })
		menu.MenuPort = reserved.Addr().(*net.TCPAddr).Port
		publisher["ssh"] = menu
	}
	publisher["key_file"] = key
	data, err := json.Marshal(map[string]any{"state_dir": filepath.Join(dir, "state"), "publisher": publisher})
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
	if menu != nil {
		if err := reserved.Close(); err != nil {
			t.Fatal(err)
		}
		if err := b.StartSSHMenu(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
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

	return srv, request, login, login("admin", adminPass), userPass
}

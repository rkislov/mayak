package webauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const host = "portal.lab.example:9443"
const spn = "HTTP/portal.lab.example@LAB.EXAMPLE"
const user = "alice@LAB.EXAMPLE"
const origin = "https://" + host

func TestPolicy(t *testing.T) {
	for _, c := range []Config{
		{SPN: "HTTP/127.0.0.1@LAB.EXAMPLE", Viewers: user},
		{SPN: "HOST/portal.lab.example@LAB.EXAMPLE", Viewers: user},
		{SPN: "HTTP/portal.lab.example@lab.example", Viewers: user},
		{SPN: spn, Viewers: "alice@OTHER.EXAMPLE"},
		{SPN: spn, Viewers: user + "," + user},
		{SPN: spn, Viewers: "* @LAB.EXAMPLE"},
		{SPN: spn, Operators: user},
		{SPN: spn},
	} {
		if _, _, err := c.policy(9443, false); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	c := Config{SPN: spn, Viewers: user, Operators: user}
	if _, _, err := c.policy(9443, true); err == nil {
		t.Fatal("role overlap")
	}
	c.Operators = "op@LAB.EXAMPLE"
	addr, roles, err := c.policy(9443, true)
	if err != nil || roles[user] || !roles[c.Operators] || addr != host {
		t.Fatal(addr, roles, err)
	}
	c.Keytab = filepath.Join(t.TempDir(), "http.keytab")
	if err := os.WriteFile(c.Keytab, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	pair := tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"portal.lab.example"}}}
	if _, err := c.Open(9443, true, pair); err == nil {
		t.Fatal("invalid keytab accepted")
	}
	if err := os.Chmod(c.Keytab, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(9443, true, pair); err == nil || !strings.Contains(err.Error(), "владельцу") {
		t.Fatal(err)
	}
	var opts Config
	f := flag.NewFlagSet("sso", flag.ContinueOnError)
	opts.Flags(f, false)
	if opts.Enabled() || f.Parse([]string{"-web-keytab", c.Keytab}) != nil || !opts.Enabled() {
		t.Fatal("partial settings must enable SSO checks")
	}
}

func service(ttl time.Duration) *Service {
	return &Service{Host: host, roles: map[string]bool{user: false, "op@LAB.EXAMPLE": true}, sessions: make(map[string]*session), cookie: "__Host-mayak-9443",
		accept: func(token []byte) (ticket, error) {
			switch string(token) {
			case "a":
				return ticket{user, time.Now(), ttl, []byte("rep")}, nil
			case "b":
				return ticket{"alice@OTHER.EXAMPLE", time.Now(), ttl, nil}, nil
			case "c":
				return ticket{"op@LAB.EXAMPLE", time.Now(), ttl, nil}, nil
			}
			return ticket{}, errors.New("bad ticket")
		}}
}

func send(h http.Handler, method, path, auth string, c *http.Cookie, from string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, origin+path, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	r.Header.Set("Origin", from)
	r.Header.Set("X-Remote-User", user)
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLogin(t *testing.T) {
	s := service(time.Hour)
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := Current(r)
		if !ok || id.Principal != user || id.Operator {
			t.Error(id)
		}
		w.WriteHeader(200)
	}))
	for _, auth := range []string{"", "Basic YQ==", "Negotiate ", "Negotiate ??", "Negotiate ZA==", "NTLM YQ==", "Negotiate " + strings.Repeat("x", 100000)} {
		w := send(h, "GET", "/", auth, nil, "")
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Negotiate" || len(w.Result().Cookies()) != 0 {
			t.Fatal(w.Code)
		}
	}
	if w := send(h, "GET", "/", "Negotiate Yg==", nil, ""); w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatal("foreign realm")
	}
	for _, p := range []string{"/theme", "/screen", "/input", "/mode", "/theme.js", "/mayak.css"} {
		if send(h, "GET", p, "Negotiate YQ==", nil, "").Code != 401 {
			t.Error(p)
		}
	}
	for _, url := range []string{"http://" + host + "/", "https://other.example/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		if w.Code != 421 || w.Header().Get("WWW-Authenticate") != "" {
			t.Error(url)
		}
	}
	w := send(h, "GET", "/", "Negotiate YQ==", nil, "")
	if w.Code != 200 || w.Header().Get("WWW-Authenticate") != "Negotiate cmVw" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" || strings.Contains(c.Value, user) {
		t.Fatal("cookie protections")
	}
	if send(h, "GET", "/screen", "", c, "").Code != 200 {
		t.Fatal("missing session")
	}
	if send(h, "PUT", "/theme", "", c, "https://other.example").Code != 403 || send(h, "POST", "/logout", "", c, "").Code != 403 {
		t.Fatal("CSRF")
	}
	if send(h, "PUT", "/theme", "", c, origin).Code != 200 {
		t.Fatal("same origin")
	}
	w = send(h, "POST", "/logout", "", c, origin)
	if w.Code != 200 || w.Result().Cookies()[0].MaxAge >= 0 || send(h, "GET", "/", "", c, "").Code != 401 {
		t.Fatal("logout")
	}
}

func TestCancelActiveStream(t *testing.T) {
	for _, ttl := range []time.Duration{time.Hour, 150 * time.Millisecond} {
		s := service(ttl)
		ready := make(chan context.Context, 1)
		h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := Current(r)
			if !id.Operator {
				t.Error("expected operator")
			}
			if r.URL.Path == "/screen" {
				ready <- r.Context()
				<-r.Context().Done()
			}
		}))
		cookie := send(h, "GET", "/", "Negotiate Yw==", nil, "").Result().Cookies()[0]
		go send(h, "GET", "/screen", "", cookie, "")
		var ctx context.Context
		select {
		case ctx = <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("no session")
		}
		if ttl == time.Hour {
			send(h, "POST", "/logout", "", cookie, origin)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("stream still open")
		}
		if send(h, "GET", "/mode", "", cookie, "").Code != 401 {
			t.Fatal("stale cookie")
		}
	}
}

func TestManagedDirectoryPolicy(t *testing.T) {
	for _, cfg := range []Config{
		{SPN: spn, Admins: user},
		{SPN: spn, Directory: "catalog"},
		{SPN: spn, Directory: "catalog", Admins: user, Viewers: user},
		{SPN: spn, Directory: "catalog", Admins: user, AD: "other"},
		{SPN: spn, Directory: "catalog", Admins: user, Policy: "policy"},
		{SPN: spn, Policy: "policy", Viewers: user},
		{SPN: spn, Policy: "policy", AD: "other"},
	} {
		if _, _, err := cfg.policy(9443, false); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	cfg := Config{SPN: spn, Directory: "catalog", Admins: user, Viewers: "viewer@LAB.EXAMPLE"}
	if _, roles, err := cfg.policy(9443, false); err != nil || len(roles) != 2 || roles[user] {
		t.Fatal(roles, err)
	}
	cfg = Config{SPN: spn, Policy: "policy"}
	for _, control := range []bool{false, true} {
		if _, roles, err := cfg.policy(9443, control); err != nil || len(roles) != 0 {
			t.Fatal("local grants in managed desktop mode", roles, err)
		}
	}
}

func TestDirectoryAdminIsIndependentOfControl(t *testing.T) {
	s := service(time.Hour)
	s.admins = map[string]bool{user: true}
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := Current(r)
		if !ok || id.Admin != (id.Principal == user) || id.Admin == id.Operator {
			t.Error(id)
		}
		w.WriteHeader(200)
	}))
	for _, token := range []string{"YQ==", "Yw=="} {
		login := send(h, "GET", "/", "Negotiate "+token, nil, "")
		if login.Code != 200 {
			t.Fatal(login.Code)
		}
		cookie := login.Result().Cookies()[0]
		if send(h, "PUT", "/api/directory", "", cookie, "https://other.example").Code != 403 {
			t.Fatal("accepted foreign origin")
		}
		if send(h, "GET", "/api/directory", "", cookie, "").Code != 200 {
			t.Fatal("session")
		}
	}
}

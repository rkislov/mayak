package webauth

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
)

func TestLocalHostAndCertificate(t *testing.T) {
	pair := tls.Certificate{Leaf: &x509.Certificate{
		DNSNames: []string{"localhost", "portal.lab.example"}, IPAddresses: []net.IP{net.ParseIP("::1")},
	}}
	for _, tc := range []struct {
		name string
		port int
		want string
	}{
		{"", 443, "localhost"},
		{"PORTAL.lab.example", 9443, host},
		{"::1", 443, "[::1]"},
		{"::1", 9443, "[::1]:9443"},
		{"other.lab.example", 9443, ""},
		{"localhost:9443", 9443, ""},
		{"localhost", 0, ""},
		{"localhost", 65536, ""},
	} {
		s, err := localService(new(localuser.Store), tc.name, tc.port, pair)
		if tc.want == "" {
			if err == nil {
				t.Fatal("invalid local service endpoint", tc)
			}
		} else if err != nil || s.Host != tc.want {
			t.Fatal("wrong canonical endpoint", tc, err)
		}
	}
	if _, err := localService(new(localuser.Store), "localhost", 443, tls.Certificate{}); err == nil {
		t.Fatal("allowed local login without a certificate")
	}
}

func TestLocalLoginBoundaries(t *testing.T) {
	s := service(time.Minute)
	s.accept = nil
	s.Local = new(localuser.Store)
	s.Directory = new(ad.Manager)
	s.LoginPage = func(w http.ResponseWriter, _ bool, msg string) { io.WriteString(w, msg) }
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mayak.css" {
			t.Error("anonymous access to protected route", r.URL.Path)
		}
		w.WriteHeader(204)
	}))
	if w := send(h, "GET", "/", "Negotiate YQ==", nil, ""); w.Code != 303 || w.Header().Get("Location") != "/login" || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("missing local login redirect")
	}
	if send(h, "GET", "/mayak.css", "", nil, "").Code != 204 || send(h, "GET", "/api/connections", "", nil, "").Code != 401 {
		t.Fatal("login stylesheet or protected API boundary")
	}
	const form = "application/x-www-form-urlencoded"
	const body = "username=ops&password=short"
	for _, tc := range []struct {
		method, target, from, media, body string
		status                            int
	}{
		{"GET", origin + "/login", "", "", "", 200},
		{"GET", origin + "/login?password=short", "", "", "", 400},
		{"GET", "http://" + host + "/login", "", "", "", 421},
		{"POST", "https://other.example/login", origin, form, body, 421},
		{"POST", origin + "/login", "", form, body, 403},
		{"POST", origin + "/login", "https://other.example", form, body, 403},
		{"PUT", origin + "/login", origin, form, body, 405},
		{"POST", origin + "/login?username=ops", origin, form, body, 400},
		{"POST", origin + "/login", origin, "application/json", body, 415},
		{"POST", origin + "/login", origin, form, "username=ops", 400},
		{"POST", origin + "/login", origin, form, body + "&username=again", 400},
		{"POST", origin + "/login", origin, form, body + "&password=again", 400},
		{"POST", origin + "/login", origin, form, body + "&role=admin", 400},
		{"POST", origin + "/login", origin, form, body + strings.Repeat("x", 4096), 400},
	} {
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		if tc.from != "" {
			r.Header.Set("Origin", tc.from)
		}
		r.Header.Set("Content-Type", tc.media)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		policy := "no-referrer"
		if tc.status == 200 {
			policy = "same-origin" // The login form's POST must include its Origin.
		}
		if w.Code != tc.status || len(w.Result().Cookies()) != 0 || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Referrer-Policy") != policy || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s %s got %d, want %d with no session", tc.method, tc.target, w.Code, tc.status)
		}
	}
	if len(s.attempts) != 0 {
		t.Fatal("malformed requests reached password verification")
	}
	var response string
	for i := range 9 {
		r := httptest.NewRequest("POST", origin+"/login", strings.NewReader(body))
		r.Header.Set("Content-Type", form)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Forwarded-For", "192.0.2."+string(rune('1'+i)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if len(w.Result().Cookies()) != 0 || w.Header().Get("Referrer-Policy") != "same-origin" ||
			strings.Contains(w.Body.String(), "short") || strings.Contains(w.Body.String(), "ops") {
			t.Fatal("failed login leaked credentials or granted a session")
		}
		if i == 8 {
			if w.Code != 429 || w.Header().Get("Retry-After") == "" {
				t.Fatal("no request limit on direct client IP")
			}
		} else if w.Code != 401 || i != 0 && response != w.Body.String() {
			t.Fatal("inconsistent login rejection")
		}
		response = w.Body.String()
	}
	if s.verifying != 0 || len(s.attempts) != 1 {
		t.Fatal("verification limit or source tracking")
	}
	for range 4 {
		if !s.beginAttempt("192.0.2.10") {
			t.Fatal("too few concurrent verification slots")
		}
	}
	if s.beginAttempt("192.0.2.11") {
		t.Fatal("too many concurrent verifications")
	}
}

func TestLocalLoginLogoutAndRevocation(t *testing.T) {
	const password = "test local secret + &="
	path := filepath.Join(t.TempDir(), "users.json")
	if err := localuser.Init(path, "admin", password); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Local: path, Directory: "catalog", Host: "portal.lab.example"}
	pair := tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{cfg.Host}}}
	s, err := cfg.Open(9443, false, pair)
	if err != nil {
		t.Fatal(err)
	}
	s.Directory = new(ad.Manager)
	s.LoginPage = func(w http.ResponseWriter, _ bool, msg string) { io.WriteString(w, msg) }
	var current Identity
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		current, ok = Current(r)
		if !ok {
			t.Error("missing identity")
		}
		w.WriteHeader(204)
	}))
	login := func() *http.Cookie {
		t.Helper()
		body := url.Values{"username": {"admin"}, "password": {password}}
		r := httptest.NewRequest("POST", origin+"/login", strings.NewReader(body.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: s.cookie, Value: "untrusted"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cookies := w.Result().Cookies()
		if w.Code != 303 || w.Header().Get("Location") != "/" || len(cookies) != 1 || strings.Contains(w.Body.String(), password) {
			t.Fatal("login failed", w.Code)
		}
		c := cookies[0]
		if c.Name != "__Host-mayak-9443" || c.Value == "" || c.Value == "untrusted" || !c.Secure || !c.HttpOnly ||
			c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteStrictMode {
			t.Fatal("unsafe session cookie")
		}
		if send(h, "GET", "/api/connections", "", c, "").Code != 204 || !current.Local || !current.Admin || !current.Managed ||
			current.Operator || current.Profile() != "local:admin" || !current.Visitor.Local ||
			current.Visitor.ObjectID != s.Local.List().Users[0].ID || current.Done() == nil {
			t.Fatal("unexpected local identity or authority")
		}
		return c
	}
	assertRevoked := func(c *http.Cookie) {
		t.Helper()
		if send(h, "GET", "/api/connections", "", c, "").Code != 401 {
			t.Fatal("expired cookie retained API access")
		}
		select {
		case <-current.Done():
		case <-time.After(time.Second):
			t.Fatal("active session not canceled")
		}
	}
	c := login()
	if send(h, "GET", "/logout", "", c, "").Code != 405 ||
		send(h, "POST", "/logout", "", c, "https://other.example").Code != 403 ||
		send(h, "GET", "/api/connections", "", c, "").Code != 204 {
		t.Fatal("logout allowed without same-origin POST")
	}
	w := send(h, "POST", "/logout", "", c, origin)
	cookies := w.Result().Cookies()
	if w.Code != 303 || w.Header().Get("Location") != "/login" || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatal("logout failed")
	}
	assertRevoked(c)
	next := login()
	if c.Value == next.Value {
		t.Fatal("session token reused")
	}
	list := s.Local.List()
	if err := s.Local.Edit(localuser.Edit{Revision: list.Revision, ID: list.Users[0].ID, Admin: true, Grants: []string{"new-version"}}); err != nil {
		t.Fatal(err)
	}
	assertRevoked(next)
}

func TestLocalAndKerberosSessions(t *testing.T) {
	s := service(time.Minute)
	s.Directory = new(ad.Manager)
	path := filepath.Join(t.TempDir(), "local.json")
	const password = "test local credentials"
	if err := localuser.Init(path, "admin", password); err != nil {
		t.Fatal(err)
	}
	var err error
	s.Local, err = localuser.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.LoginPage = func(w http.ResponseWriter, kerberos bool, msg string) {
		if !kerberos {
			t.Error("missing Kerberos login option")
		}
	}
	var current Identity
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current, _ = Current(r)
		w.WriteHeader(204)
	}))
	if w := send(h, "GET", "/", "", nil, ""); w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Negotiate" {
		t.Fatal("Kerberos entry point changed")
	}
	if w := send(h, "GET", "/login", "", nil, ""); w.Code != 200 || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("local form requires a ticket")
	}
	w := send(h, "GET", "/", "Negotiate YQ==", nil, "")
	if w.Code != 204 || current.Local || current.Admin || current.Principal != user {
		t.Fatal("unexpected Kerberos privileges")
	}
	kerberos := w.Result().Cookies()[0]
	done := current.Done()
	form := url.Values{"username": {"admin"}, "password": {password}}
	r := httptest.NewRequest("POST", origin+"/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	r.AddCookie(kerberos)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatal("cannot switch to local account")
	}
	select {
	case <-done:
	default:
		t.Fatal("previous login survived account switch")
	}
	if send(h, "GET", "/api/desktops", "", kerberos, "").Code != 401 {
		t.Fatal("old cookie accepted")
	}
	c := w.Result().Cookies()[0]
	if send(h, "GET", "/", "Negotiate YQ==", c, "").Code != 204 || !current.Local || !current.Admin || current.Principal != "admin" {
		t.Fatal("browser Kerberos header replaced the active local identity")
	}
	if w := send(h, "POST", "/logout", "", c, origin); w.Code != 303 || w.Header().Get("Location") != "/login" {
		t.Fatal("logout should return to the local form")
	}
}

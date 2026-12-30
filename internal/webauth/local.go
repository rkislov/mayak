package webauth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/target"
)

func localService(store *localuser.Store, host string, port int, pair tls.Certificate) (*Service, error) {
	if host == "" {
		host = "localhost"
	}
	if (host != "localhost" && !target.DNSName(host) && net.ParseIP(host) == nil) || port < 1 || port > 65535 ||
		pair.Leaf == nil || pair.Leaf.VerifyHostname(host) != nil {
		return nil, errors.New("укажите корректное имя портала из SAN сертификата HTTPS")
	}
	host = strings.ToLower(host)
	if port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return &Service{Host: host, Local: store, cookie: fmt.Sprintf("__Host-mayak-%d", port), sessions: make(map[string]*session)}, nil
}

type attempt struct {
	until time.Time
	count int
}

// Limit both the per-source attempts and the number of simultaneous password
// checks. Only the direct TCP peer is trusted, never a forwarding header.
func (s *Service) beginAttempt(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verifying >= 4 {
		return false
	}
	if s.attempts == nil {
		s.attempts = make(map[string]attempt)
	}
	now := time.Now()
	a := s.attempts[ip]
	if !now.Before(a.until) {
		if len(s.attempts) >= 2048 {
			for k, v := range s.attempts {
				if !now.Before(v.until) {
					delete(s.attempts, k)
				}
			}
			if len(s.attempts) >= 2048 {
				return false
			}
		}
		a = attempt{until: now.Add(time.Minute)}
	}
	if a.count >= 8 {
		return false
	}
	a.count++
	s.attempts[ip] = a
	s.verifying++
	return true
}

func (s *Service) localLogin(w http.ResponseWriter, r *http.Request, old *session) {
	if s.LoginPage == nil || s.Directory == nil {
		http.Error(w, "Локальный вход не настроен", http.StatusServiceUnavailable)
		return
	}
	if r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	page := func(status int, msg string) {
		// Form POST must retain the same-origin Origin header for CSRF checks.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		s.LoginPage(w, s.accept != nil, msg)
	}
	switch r.Method {
	case "GET":
		page(200, "")
		return
	case "POST":
	default:
		w.WriteHeader(405)
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/x-www-form-urlencoded" {
		w.WriteHeader(415)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || len(r.PostForm) != 2 || len(r.PostForm["username"]) != 1 || len(r.PostForm["password"]) != 1 {
		w.WriteHeader(400)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.beginAttempt(ip) {
		w.Header().Set("Retry-After", "60")
		page(429, "Слишком много попыток. Попробуйте через минуту.")
		return
	}
	user, ok := s.Local.Verify(r.PostForm.Get("username"), r.PostForm.Get("password"))
	s.mu.Lock()
	s.verifying--
	// A valid login should not reset failures on other accounts from this IP.
	if a := s.attempts[ip]; ok && a.count > 0 {
		a.count--
		s.attempts[ip] = a
	}
	s.mu.Unlock()
	if !ok {
		page(401, "Не удалось войти. Проверьте логин и пароль.")
		return
	}
	v := ad.Visitor{Principal: "local:" + user.Username, Authenticated: time.Now(), ObjectID: user.ID, Local: true}
	s.mu.Lock()
	sess := s.createSession(w, Identity{Principal: user.Username, Visitor: v, Admin: user.Admin, Managed: true, Local: true}, 15*time.Minute, time.Time{})
	s.mu.Unlock()
	if sess == nil {
		return
	}
	if old != nil {
		old.cancel()
	}
	log.Printf("Локальный вход %q", user.Username)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

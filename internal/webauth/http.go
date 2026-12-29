package webauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Identity struct {
	Principal string
	Operator  bool
}

type identityKey struct{}

func Current(r *http.Request) (Identity, bool) {
	id, ok := r.Context().Value(identityKey{}).(Identity)
	return id, ok
}

type session struct {
	user   Identity
	ctx    context.Context
	cancel context.CancelFunc
}

type Service struct {
	Host     string
	roles    map[string]bool
	accept   acceptFunc
	cookie   string
	mu       sync.Mutex
	sessions map[string]*session
}

func (s *Service) lookup(key string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.sessions[key]; v != nil && v.ctx.Err() == nil {
		return v
	}
	return nil
}

func (s *Service) start(w http.ResponseWriter, id Identity, ttl time.Duration) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= 1024 {
		return nil
	}
	token := rand.Text()
	ctx, cancel := context.WithTimeout(context.Background(), min(ttl, 15*time.Minute))
	v := &session{id, ctx, cancel}
	s.sessions[token] = v
	context.AfterFunc(ctx, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.sessions, token)
	})
	http.SetCookie(w, s.sessionCookie(token))
	return v
}

func (s *Service) sessionCookie(token string) *http.Cookie {
	c := &http.Cookie{Name: s.cookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if token == "" {
		c.MaxAge = -1
	}
	return c
}

// Negotiate only on the entry page. Subresources and state changes require
// the session, so a failed API call cannot silently log the user back in.
func (s *Service) login(w http.ResponseWriter, r *http.Request) *session {
	if r.Method != "GET" || r.URL.Path != "/" {
		http.Error(w, "Откройте главную страницу для входа", 401)
		return nil
	}
	headers := r.Header.Values("Authorization")
	challenge := func() {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		http.Error(w, "Для входа нужен билет Kerberos", 401)
	}
	if len(headers) != 1 || len(headers[0]) > 96<<10 {
		challenge()
		return nil
	}
	scheme, data, _ := strings.Cut(headers[0], " ")
	if !strings.EqualFold(scheme, "Negotiate") || data == "" {
		challenge()
		return nil
	}
	token, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil || len(token) == 0 || len(token) > 64<<10 {
		challenge()
		return nil
	}
	name, reply, ttl, err := s.accept(token)
	if err != nil || ttl <= 0 || name == "" {
		challenge()
		return nil
	}
	if len(reply) > 0 {
		w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(reply))
	}
	operator, ok := s.roles[name]
	if !ok {
		http.Error(w, "Доступ к интерфейсу не предоставлен", 403)
		return nil
	}
	v := s.start(w, Identity{name, operator}, ttl)
	if v == nil {
		http.Error(w, "Лимит сеансов исчерпан", 503)
	}
	return v
}

func (s *Service) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.TLS == nil || !strings.EqualFold(r.Host, s.Host) {
			http.Error(w, "Неверный адрес службы", 421)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("Origin") != "https://"+s.Host {
			http.Error(w, "Неверный источник запроса", 403)
			return
		}
		var v *session
		if c, err := r.Cookie(s.cookie); err == nil {
			v = s.lookup(c.Value)
		}
		if r.URL.Path == "/logout" {
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			if v != nil {
				v.cancel()
			}
			http.SetCookie(w, s.sessionCookie(""))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><html lang="ru"><meta charset="utf-8"><title>Маяк · Выход</title><p>Сеанс «Маяка» завершён. Билет Kerberos остался в системе.</p><a href="/">Войти снова</a></html>`)
			return
		}
		if v == nil {
			v = s.login(w, r)
			if v == nil {
				return
			}
		}
		// Terminate an open desktop stream on expiry or logout from another tab.
		ctx, cancel := context.WithCancel(context.WithValue(r.Context(), identityKey{}, v.user))
		defer cancel()
		stop := context.AfterFunc(v.ctx, cancel)
		defer stop()
		if v.ctx.Err() != nil {
			w.WriteHeader(401)
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

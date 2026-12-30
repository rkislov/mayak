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

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
)

type Identity struct {
	Local      bool
	Principal  string
	Visitor    ad.Visitor
	Operator   bool
	Admin      bool
	SSHAuditor bool
	Managed    bool
	ObjectID   string
	Synced     time.Time
	done       <-chan struct{}
}

// Done closes on revocation, logout or expiry, independently of HTTP requests.
func (i Identity) Done() <-chan struct{} { return i.done }

func (i Identity) Profile() string {
	if i.Local {
		return i.Visitor.Principal
	}
	if i.ObjectID == "" {
		return i.Principal
	}
	_, realm, _ := strings.Cut(i.Principal, "@")
	return i.ObjectID + "@" + realm
}

type identityKey struct{}

func Current(r *http.Request) (Identity, bool) {
	id, ok := r.Context().Value(identityKey{}).(Identity)
	return id, ok
}

type session struct {
	user    Identity
	ctx     context.Context
	cancel  context.CancelFunc
	expires time.Time
}

type Service struct {
	Local       *localuser.Store
	LoginPage   func(http.ResponseWriter, bool, string)
	attempts    map[string]attempt
	verifying   int
	Host        string
	Directory   *ad.Manager
	roles       map[string]bool
	admins      map[string]bool
	grants      map[string]ad.Grant
	synced      time.Time
	unavailable bool
	accept      acceptFunc
	cookie      string
	mu          sync.Mutex
	sessions    map[string]*session
}

func (s *Service) lookup(key string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.sessions[key]; v != nil && v.ctx.Err() == nil {
		if v.user.Local {
			if _, ok := s.Local.Current(v.user.Visitor.ObjectID); !ok {
				v.cancel()
				return nil
			}
		}
		return v
	}
	return nil
}

func (s *Service) start(w http.ResponseWriter, t ticket) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unavailable {
		http.Error(w, "Проверка прав AD временно недоступна", 503)
		return nil
	}
	operator, allowed := s.roles[t.principal]
	visitor := ad.Visitor{Principal: t.principal, Authenticated: t.authenticated}
	if s.Directory != nil {
		visitor.ObjectID = s.Directory.PortalObjectID(visitor)
		allowed = allowed || visitor.ObjectID != ""
	}
	grant := ad.Grant{Operator: operator}
	ttl := min(t.lifetime, 15*time.Minute)
	if s.grants != nil {
		grant, allowed = s.grants[t.principal]
		// A reused logon name must not authorize a ticket issued before
		// the current AD account existed. Both times have second precision.
		allowed = allowed && t.authenticated.Unix() > 0 && t.authenticated.After(grant.Created)
		if !grant.Expires.IsZero() {
			ttl = min(ttl, time.Until(grant.Expires))
		}
	}
	if !allowed || ttl <= 0 {
		http.Error(w, "Доступ к интерфейсу не предоставлен", 403)
		return nil
	}
	id := Identity{Managed: s.Directory != nil, Visitor: visitor, Principal: t.principal, Admin: s.admins[t.principal], Operator: grant.Operator, ObjectID: grant.ID}
	return s.createSession(w, id, ttl, grant.Expires)
}

// Called with the session lock held, for either login mechanism.
func (s *Service) createSession(w http.ResponseWriter, id Identity, ttl time.Duration, expires time.Time) *session {
	if len(s.sessions) >= 1024 {
		http.Error(w, "Лимит сеансов исчерпан", 503)
		return nil
	}
	token := rand.Text()
	ctx, cancel := context.WithTimeout(context.Background(), ttl)
	id.done = ctx.Done()
	v := &session{user: id, ctx: ctx, cancel: cancel, expires: expires}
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
	t, err := s.accept(token)
	if err != nil || t.lifetime <= 0 || t.principal == "" {
		challenge()
		return nil
	}
	if len(t.reply) > 0 {
		w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(t.reply))
	}
	return s.start(w, t)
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
		if r.Method != "GET" && r.Method != "HEAD" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+s.Host) {
			http.Error(w, "Неверный источник запроса", 403)
			return
		}
		var v *session
		if c, err := r.Cookie(s.cookie); err == nil {
			v = s.lookup(c.Value)
		}
		if s.Local != nil {
			if r.URL.Path == "/mayak.css" && (r.Method == "GET" || r.Method == "HEAD") {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/login" {
				s.localLogin(w, r, v)
				return
			}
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
			if s.Local != nil && (s.accept == nil || v != nil && v.user.Local) {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><html lang="ru"><meta charset="utf-8"><title>Маяк · Выход</title><p>Сеанс «Маяка» завершён. Билет Kerberos остался в системе.</p><a href="/">Войти снова</a></html>`)
			return
		}
		if v == nil {
			if s.accept == nil {
				if s.Local != nil && r.URL.Path == "/" && r.Method == "GET" {
					http.Redirect(w, r, "/login", http.StatusSeeOther)
				} else {
					w.WriteHeader(http.StatusUnauthorized)
				}
				return
			}
			v = s.login(w, r)
			if v == nil {
				return
			}
		}
		// Terminate an open desktop stream on expiry or logout from another tab.
		s.mu.Lock()
		// A directory administrator may have signed in before receiving a
		// first grant. Pin its AD object as soon as it becomes available.
		if s.Directory != nil && !v.user.Local && v.user.Visitor.ObjectID == "" &&
			(r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/api/desktops") || strings.HasPrefix(r.URL.Path, "/api/ssh-audit")) {
			v.user.Visitor.ObjectID = s.Directory.PortalObjectID(v.user.Visitor)
		}
		id := v.user
		id.Synced = s.synced
		s.mu.Unlock()
		if s.Directory != nil && !id.Admin {
			id.SSHAuditor = s.Directory.SSHObserver(id.Visitor)
		}
		ctx, cancel := context.WithCancel(context.WithValue(r.Context(), identityKey{}, id))
		defer cancel()
		stop := context.AfterFunc(v.ctx, cancel)
		defer stop()
		if v.ctx.Err() != nil {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/session" && r.Method == "GET" && id.ObjectID != "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, id.Synced.Format(time.RFC3339))
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

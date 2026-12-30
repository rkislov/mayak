package desktop

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/rkislov/mayak/internal/webauth"
	"github.com/rkislov/mayak/web"
)

type Screen struct {
	latest atomic.Pointer[[]byte]
	Input  Controller
}

func (s *Screen) Publish(frame []byte) { s.latest.Store(&frame) }

// View exposes only the latest authenticated desktop frame. Slow viewers
// skip stale frames instead of accumulating an unbounded queue.
func (s *Screen) View(password string) http.Handler {
	return s.Handler(password, "")
}

func (s *Screen) Handler(password, control string) http.Handler {
	next := s.authorized()
	operator := sha256.Sum256([]byte(control))
	enabled := control != "" && control != password
	expected := sha256.Sum256([]byte(password))
	configured := password != ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.TLS == nil || (r.Method != "GET" && r.URL.Path != "/input") {
			http.NotFound(w, r)
			return
		}
		user, secret, ok := r.BasicAuth()
		got := sha256.Sum256([]byte(secret))
		canControl := ok && enabled && user == "operator" && subtle.ConstantTimeCompare(got[:], operator[:]) == 1
		if !canControl && (!ok || user != "mayak" || !configured || subtle.ConstantTimeCompare(got[:], expected[:]) != 1) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Mayak", charset="UTF-8"`)
			http.Error(w, "Authentication required", 401)
			return
		}
		next(w, r, canControl)
	})
}

// Kerberos has no Basic path, including for the stream and input API.
func (s *Screen) Kerberos(auth *webauth.Service) http.Handler {
	next := s.authorized()
	return auth.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		if !ok {
			w.WriteHeader(403)
			return
		}
		next(w, r, id.Operator)
	}))
}

func (s *Screen) authorized() func(http.ResponseWriter, *http.Request, bool) {
	assets := web.Desktop()
	return func(w http.ResponseWriter, r *http.Request, canControl bool) {
		if r.Method != "GET" && r.URL.Path != "/input" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/mode":
			if canControl {
				io.WriteString(w, "control")
			} else {
				io.WriteString(w, "view")
			}
			return
		case "/input":
			if !canControl {
				w.WriteHeader(403)
				return
			}
			s.Input.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/screen" {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
			assets.ServeHTTP(w, r)
			return
		}
		controller := http.NewResponseController(w)
		w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=mayak")
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		id, _ := webauth.Current(r)
		var prev *[]byte
		var last time.Time
		for {
			select {
			case <-r.Context().Done():
				return
			case now := <-tick.C:
				if revoked(id.Done()) {
					return
				}
				next := s.latest.Load()
				if next == nil || (next == prev && now.Sub(last) < time.Second) {
					continue
				}
				prev = next
				last = now
				frame := *next
				controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(w, "--mayak\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(frame)); err != nil {
					return
				}
				if _, err := w.Write(frame); err != nil {
					return
				}
				if _, err := w.Write([]byte("\r\n")); err != nil {
					return
				}
				if controller.Flush() != nil {
					return
				}
				controller.SetWriteDeadline(time.Time{})
			}
		}
	}
}

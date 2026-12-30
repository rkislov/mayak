package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/dbvideo"
	"github.com/rkislov/mayak/internal/webauth"
)

func dbeaverRoutes(mux *http.ServeMux, b *ad.Broker) {
	mux.HandleFunc("GET /api/db-audit/{session}/video", func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		w.Header().Set("Cache-Control", "no-store")
		if !ok || !id.Admin || id.Done() == nil || r.TLS == nil || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		video, err := b.AuditVideo(id.Visitor.Principal, r.PathValue("session"))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		defer video.Close()
		serveVideo(w, r, video)
	})

	mux.HandleFunc("GET /api/desktops/{id}/db/dbeaver", func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		if !ok || id.Done() == nil || r.TLS == nil || r.Method != "GET" || r.URL.RawQuery != "" ||
			len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+r.Host {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		serveDBeaver(c, id.Done(), func(ctx context.Context, input <-chan dbeaver.Input, frame func(context.Context, []byte) error) error {
			return b.RunDBeaver(ctx, id.Visitor, r.PathValue("id"), id.Done(), input, frame)
		})
	})
}

// Protect cancels the HTTP context on logout or expiry, including during
// large downloads. Check on every read so a completed review cannot outlive it.
type videoReader struct {
	io.ReadSeeker
	ctx context.Context
}

func (v videoReader) Read(p []byte) (int, error) {
	if err := v.ctx.Err(); err != nil {
		return 0, err
	}
	return v.ReadSeeker.Read(p)
}

func serveVideo(w http.ResponseWriter, r *http.Request, video io.ReadSeeker) {
	w.Header().Set("Content-Type", "video/webm")
	http.ServeContent(w, r, "dbeaver.webm", time.Time{}, videoReader{video, r.Context()})
}

func serveDBeaver(c *websocket.Conn, done <-chan struct{}, run func(context.Context, <-chan dbeaver.Input, func(context.Context, []byte) error) error) {
	// After hijacking the HTTPS connection its lifetime is bound to the
	// authenticated session, client disconnect and broker revocation.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
			cancel()
		}
	}()
	c.SetReadLimit(512)
	first, stop := context.WithTimeout(ctx, 8*time.Second)
	kind, data, err := c.Read(first)
	stop()
	var hello struct {
		Type    string `json:"type"`
		Consent bool   `json:"consent"`
	}
	if err != nil || kind != websocket.MessageText || !control(data, &hello) || hello.Type != "start" || !hello.Consent {
		c.Close(websocket.StatusPolicyViolation, "recording consent required")
		return
	}
	if err := sendTerminal(ctx, c, map[string]string{"type": "status", "message": "Запускаем DBeaver с записью экрана…"}); err != nil {
		return
	}
	input := make(chan dbeaver.Input, 64)
	go func() {
		defer cancel()
		for {
			kind, data, err := c.Read(ctx)
			var event dbeaver.Input
			if err != nil || kind != websocket.MessageText || !control(data, &event) || event.Type == "close" || event.Type == "start" {
				return
			}
			select {
			case input <- event:
			default:
				return // Lost key releases are unsafe. End an overloaded session.
			}
		}
	}()
	go pingTerminal(ctx, c, cancel)
	err = run(ctx, input, func(session context.Context, jpg []byte) error {
		return writeFrame(session, c, websocket.MessageBinary, jpg)
	})
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		message := "Не удалось продолжить сеанс DBeaver. Проверьте подключение и повторите попытку."
		switch {
		case errors.Is(err, ad.ErrHidden):
			message = "Подключение DBeaver недоступно."
		case errors.Is(err, ad.ErrCapacity), errors.Is(err, ad.ErrBusy):
			message = "Нет свободного рабочего стола. Повторите попытку позже."
		case errors.Is(err, dbvideo.ErrLimit):
			message = "Достигнут предел записи. Сеанс завершён."
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			message = "Время сеанса истекло или доступ отозван."
		}
		sendTerminal(ctx, c, map[string]string{"type": "error", "message": message})
	}
	c.Close(websocket.StatusNormalClosure, "session ended")
}

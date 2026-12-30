package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/sshgate"
	"github.com/rkislov/mayak/internal/webauth"
)

func sshRoutes(mux *http.ServeMux, b *ad.Broker) {
	issue := func(native bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id, _ := webauth.Current(r)
			w.Header().Set("Cache-Control", "no-store")
			const header = "X-Mayak-SSH-Policy"
			if values := r.Header.Values(header); len(values) > 1 || len(values) == 1 && values[0] == "" {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			a, err := b.IssueSSHWithPolicy(id.Visitor, r.PathValue("id"), id.Done(), native, r.Header.Get(header))
			if errors.Is(err, ad.ErrSSHPolicyChanged) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			if errors.Is(err, ad.ErrCapacity) {
				w.WriteHeader(409)
				return
			}
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(a)
		}
	}
	mux.HandleFunc("POST /api/desktops/{id}/ssh", issue(false))
	mux.HandleFunc("POST /api/desktops/{id}/ssh/native", issue(true))
	mux.HandleFunc("GET /api/desktops/{id}/ssh", func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		if !ok || id.Done() == nil || r.TLS == nil || r.Method != "GET" || r.URL.RawQuery != "" ||
			len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+r.Host {
			w.WriteHeader(403)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(32 << 10)
		// After HTTP hijacking the portal session, not the HTTP request, owns
		// the lifetime. The broker binds the admission to this exact Done channel.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first, stop := context.WithTimeout(ctx, 8*time.Second)
		kind, data, err := c.Read(first)
		stop()
		var hello struct {
			Token string `json:"token"`
			size
		}
		if err != nil || kind != websocket.MessageText || len(data) > 512 || !control(data, &hello) ||
			len(hello.Token) != 26 || !sshgate.ValidSize(hello.Cols, hello.Rows) {
			c.Close(websocket.StatusPolicyViolation, "invalid admission")
			return
		}
		ready := make(chan *sshgate.Shell, 1)
		go func() {
			defer cancel()
			readTerminal(ctx, c, ready)
		}()
		err = b.WebSSH(ctx, id.Visitor, r.PathValue("id"), hello.Token, r.RemoteAddr, id.Done(), hello.Cols, hello.Rows,
			func(active context.Context, s *sshgate.Shell) error {
				if err := sendTerminal(active, c, map[string]any{"type": "ready"}); err != nil {
					return err
				}
				ready <- s
				go pingTerminal(active, c, cancel)
				return writeTerminal(active, c, s)
			})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			msg := "Не удалось подключиться по SSH. Проверьте доступность сервера и учётную запись."
			if errors.Is(err, ad.ErrSSHReview) {
				msg = "Наблюдение не подтверждено. Подключение закрыто."
			}
			if errors.Is(err, ad.ErrSSHAudit) {
				msg = "Не удалось записать сеанс SSH. Подключение закрыто."
			}
			if errors.Is(err, ad.ErrHidden) {
				msg = "Допуск недействителен. Откройте подключение заново."
			}
			if errors.Is(err, sshgate.ErrHostKey) {
				msg = "Ключ сервера SSH не совпадает с доверенным. Вход заблокирован."
			}
			if errors.Is(err, context.Canceled) {
				msg = "Доступ к терминалу завершён."
			}
			sendTerminal(ctx, c, map[string]any{"type": "error", "message": msg})
		}
		c.Close(websocket.StatusNormalClosure, "session ended")
	})
}

type size struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func control(p []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(p))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func readTerminal(ctx context.Context, c *websocket.Conn, ready <-chan *sshgate.Shell) {
	var shell *sshgate.Shell
	for {
		kind, p, err := c.Read(ctx)
		if err != nil {
			return
		}
		if shell == nil {
			select {
			case shell = <-ready:
			case <-ctx.Done():
				return
			}
		}
		switch kind {
		case websocket.MessageBinary:
			if _, err := shell.Write(p); err != nil {
				return
			}
		case websocket.MessageText:
			var window size
			if len(p) > 128 || !control(p, &window) || shell.Resize(window.Cols, window.Rows) != nil {
				return
			}
		default:
			return
		}
	}
}

// Awaiting pongs bounds the lifetime of a half-open connection with no output.
func pingTerminal(ctx context.Context, c *websocket.Conn, cancel context.CancelFunc) {
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			ping, stop := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(ping)
			stop()
			if err != nil && ctx.Err() == nil {
				cancel()
				return
			}
		}
	}
}

func sendTerminal(ctx context.Context, c *websocket.Conn, msg any) error {
	p, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return writeFrame(ctx, c, websocket.MessageText, p)
}

func writeFrame(ctx context.Context, c *websocket.Conn, kind websocket.MessageType, p []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Write(ctx, kind, p)
}

func writeTerminal(ctx context.Context, c *websocket.Conn, s *sshgate.Shell) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.Read(buf)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if n > 0 {
			if e := writeFrame(ctx, c, websocket.MessageBinary, buf[:n]); e != nil {
				return e
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	status, err := s.Wait()
	if err != nil {
		return err
	}
	return sendTerminal(ctx, c, map[string]any{"type": "exit", "status": status})
}

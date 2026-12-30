package web

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/sshnotify"
)

// The sole non-browser route is matched before Kerberos/local login.
// Authentication is a server-only action ticket bound to the exact DM.
// Never accept a session cookie or a cross-origin browser request here.
func WithMattermostActions(portal http.Handler, b *ad.Broker) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sshnotify.MattermostCallback {
			portal.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != "POST" || r.TLS == nil || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" || err != nil || typ != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctrl := http.NewResponseController(w)
		_ = ctrl.SetReadDeadline(time.Now().Add(5 * time.Second))
		defer ctrl.SetReadDeadline(time.Time{})
		var payload struct {
			User    string `json:"user_id"`
			Channel string `json:"channel_id"`
			Post    string `json:"post_id"`
			Context struct {
				Ticket string `json:"ticket"`
			} `json:"context"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		if dec.Decode(&payload) != nil || dec.Decode(new(any)) != io.EOF || payload.Context.Ticket == "" || payload.User == "" || payload.Channel == "" || payload.Post == "" {
			w.WriteHeader(400)
			return
		}
		res := b.ChatDecision(sshnotify.Click{Channel: sshnotify.Mattermost, User: "id:" + payload.User, ChatID: payload.Channel, MessageID: payload.Post, Token: payload.Context.Ticket})
		w.Header().Set("Content-Type", "application/json")
		response := map[string]any{"ephemeral_text": res.Text}
		if res.Decided {
			response["update"] = map[string]any{"message": res.Original + "\n\n**" + res.Text + "**", "props": map[string]any{"attachments": []any{}}}
		}
		json.NewEncoder(w).Encode(response)
	})
}

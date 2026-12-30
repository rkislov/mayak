package sshnotify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTaygaPrivateCard(t *testing.T) {
	bot, user, chat, post := strings.Repeat("a", 26), strings.Repeat("b", 26), strings.Repeat("c", 26), strings.Repeat("d", 26)
	card := Card{Text: "Запрос\nСервер · Lab\nКоманда · id -un", Link: "https://portal.test/#ssh-request=q", Callback: "https://portal.test/hooks/ssh/mattermost", Yes: "yes-private", No: "no-private", Details: "info-private"}
	var mode atomic.Int32
	var polls, ack atomic.Int32
	var ref atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4/users/me":
			if mode.Load() != 3 {
				w.Header().Set("X-Version-ID", "12.0.0.tms-prototype")
			}
			fmt.Fprintf(w, `{"id":%q,"is_bot":true}`, bot)
		case "/api/v4/channels/direct":
			fmt.Fprintf(w, `{"id":%q,"type":"D"}`, chat)
		case "/api/v4/commands":
			if r.Method != "GET" {
				t.Error("silent registration")
			}
			creator := bot
			if mode.Load() == 1 {
				creator = user
			}
			fmt.Fprintf(w, `[{"trigger":"mayak","creator_id":%q,"plugin_id":"tms.bot"}]`, creator)
		case "/api/v4/posts":
			var payload map[string]any
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["channel_id"] != chat {
				t.Error("wrong DM")
				return
			}
			if payload["props"] == nil {
				ack.Add(1)
				if payload["message"] != "info" && payload["message"] != "approved" {
					t.Error("wrong reply")
				}
				fmt.Fprint(w, "{}")
				return
			}
			raw, _ := json.Marshal(payload)
			for _, secret := range []string{card.Yes, card.No, card.Details, card.Callback} {
				if strings.Contains(string(raw), secret) {
					t.Error("private webhook context leaked")
				}
			}
			if !strings.Contains(payload["message"].(string), "id -un") {
				t.Error("missing operation")
			}
			var sent mmPost
			if json.Unmarshal(raw, &sent) != nil || len(sent.Props.Attachments) != 1 || len(sent.Props.Attachments[0].Actions) != 3 {
				t.Error("broken buttons")
				return
			}
			key := strings.TrimPrefix(sent.Props.Attachments[0].Actions[0].Integration.Context.Command, "/mayak да ")
			if len(key) < 20 || !sent.hasCommands(key) {
				t.Error("invalid public reference")
			}
			ref.Store(key)
			if mode.Load() == 2 {
				delete(payload, "props")
			}
			payload["id"], payload["user_id"] = post, bot
			json.NewEncoder(w).Encode(payload)
		case "/api/v4/channels/" + chat + "/posts":
			if r.Method != "GET" {
				t.Error("invalid poll")
			}
			cursor := r.URL.Query().Get("after")
			key := ref.Load().(string)
			switch polls.Add(1) {
			case 1:
				if cursor != post {
					t.Error("read older posts")
				}
				id := strings.Repeat("e", 26)
				fmt.Fprintf(w, `{"order":[%q],"posts":{%q:{"id":%q,"user_id":%q,"channel_id":%q,"message":"/mayak уточнить %s"}}}`, id, id, id, user, chat, key)
			case 2:
				if cursor != strings.Repeat("e", 26) {
					t.Error("cursor lost")
				}
				first, later := strings.Repeat("f", 26), strings.Repeat("g", 26)
				fmt.Fprintf(w, `{"order":[%q,%q],"posts":{%q:{"id":%q,"user_id":%q,"channel_id":%q,"message":"/mayak да %s"},%q:{"id":%q,"user_id":%q,"channel_id":%q,"message":"/mayak нет %s"}}}`, later, first, first, first, user, chat, key, later, later, user, chat, key)
			default:
				t.Error("polling after decision")
			}
		default:
			t.Error("unexpected route")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c, err := NewWithSecrets(Config{PortalURL: "https://portal.test", Mattermost: &MattermostConfig{URL: server.URL, CA: testCA(t, server), Buttons: true}}, Secrets{Mattermost: "tmsbot_" + strings.Repeat("t", 60)})
	if err != nil {
		t.Fatal(err)
	}
	send := func() Result { return c.SendCard(t.Context(), Mattermost, "id:"+user, card) }
	for _, v := range []int32{1, 2, 3} {
		mode.Store(v)
		if r := send(); r.Accepted || r.Tayga != nil {
			t.Fatalf("invalid configuration %d accepted", v)
		}
	}
	mode.Store(0)
	r := send()
	if !r.Accepted || r.Tayga == nil {
		t.Fatal("no poller")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var calls int
	r.Tayga.Watch(ctx, func() bool { return true }, func(click Click) Reply {
		calls++
		if click.User != "id:"+user || click.Channel != Mattermost || click.MessageID != post || click.ChatID != chat {
			t.Error("wrong binding")
		}
		if calls == 1 && click.Token == card.Details {
			return Reply{Text: "info"}
		}
		if calls != 2 || click.Token != card.Yes {
			t.Error("out of order or replay")
		}
		return Reply{Text: "approved", Decided: true}
	})
	if calls != 2 || ack.Load() != 2 || polls.Load() != 2 {
		t.Fatal("missing response")
	}
}

func TestTaygaClickScope(t *testing.T) {
	c := &TaygaCard{chat: "dm", user: "auditor", post: "original", ref: "ref", no: "private"}
	p := mmPost{ID: "fresh", User: "auditor", Channel: "dm", Message: "/mayak нет ref"}
	if click, ok := c.click(p); !ok || click.Token != "private" {
		t.Fatal("no denial")
	}
	for _, change := range []func(*mmPost){
		func(p *mmPost) { p.ID = "original" }, func(p *mmPost) { p.User = "another" }, func(p *mmPost) { p.Channel = "public" },
		func(p *mmPost) { p.Type = "system" }, func(p *mmPost) { p.Edited = 1 }, func(p *mmPost) { p.Deleted = 1 }, func(p *mmPost) { p.Root = "thread" },
		func(p *mmPost) { p.Message = "/mayak нет other" }, func(p *mmPost) { p.Message = "да" }, func(p *mmPost) { p.Message += " extra" },
	} {
		bad := p
		change(&bad)
		if _, ok := c.click(bad); ok {
			t.Error("unbound decision")
		}
	}
}

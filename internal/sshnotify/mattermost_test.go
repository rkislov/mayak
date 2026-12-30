package sshnotify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMattermostPrivateDelivery(t *testing.T) {
	bot, user, dm := strings.Repeat("a", 26), strings.Repeat("b", 26), strings.Repeat("c", 26)
	token := "bot_" + strings.Repeat("d", 26) + "." + strings.Repeat("x", 64)
	var lookups, posts, mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong credentials")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v4/users/me":
			if mode.Load() == 2 {
				http.Redirect(w, r, "/other", 307)
				return
			}
			if mode.Load() == 3 {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(429)
				return
			}
			fmt.Fprintf(w, `{"id":%q,"is_bot":%t}`, bot, mode.Load() != 4)
		case "GET /api/v4/users/username/alice":
			lookups.Add(1)
			fmt.Fprintf(w, `{"id":%q,"is_bot":false}`, user)
		case "POST /api/v4/channels/direct":
			var members []string
			if json.NewDecoder(r.Body).Decode(&members) != nil || len(members) != 2 || members[0] != bot || members[1] != user {
				t.Error("bad participants")
			}
			kind := "D"
			if mode.Load() == 1 {
				kind = "O"
			}
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"id":%q,"type":%q}`, dm, kind)
		case "POST /api/v4/posts":
			posts.Add(1)
			var msg map[string]string
			if json.NewDecoder(r.Body).Decode(&msg) != nil || msg["channel_id"] != dm || msg["message"] != "Тест" {
				t.Error("not a direct notification")
			}
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"id":%q}`, strings.Repeat("p", 26))
		default:
			t.Error("unexpected route or redirect")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	cfg := Config{PortalURL: "https://portal.example", Mattermost: &MattermostConfig{URL: server.URL, CA: testCA(t, server)}}
	c, err := NewWithSecrets(cfg, Secrets{Mattermost: token})
	if err != nil {
		t.Fatal(err)
	}
	send := func(s string) Result { return c.Send(t.Context(), Mattermost, s, "Тест") }
	r := send("alice")
	if !r.Accepted || r.Pinned != "id:"+user || ValidRecipient(Mattermost, r.Pinned) || !send(r.Pinned).Accepted {
		t.Fatal("account not pinned")
	}
	for _, bad := range []string{"#general", "@all", "../me", "alice/test", "some?user"} {
		if ValidRecipient(Mattermost, bad) || send(bad).Accepted {
			t.Error("bad username")
		}
	}
	for _, n := range []int32{1, 2, 3, 4} {
		mode.Store(n)
		res := send(r.Pinned)
		if res.Accepted || n == 3 && res.RetryAfter != 7*time.Second {
			t.Errorf("unexpected result for mode %d", n)
		}
	}
	if lookups.Load() != 1 || posts.Load() != 2 {
		t.Fatal("recipient changed or posted to group")
	}
}

func TestMattermostPrivateWebhookContext(t *testing.T) {
	card := Card{Text: "Title\nInformation", Callback: "https://portal.test/hooks/ssh/mattermost", Link: "https://portal.test/#ssh-request=q", Yes: "positive", No: "negative", Details: "details-ticket"}
	data, err := json.Marshal(card.props(""))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Information", card.Link, card.Callback, `"ticket":"positive"`, `"ticket":"negative"`, `"ticket":"details-ticket"`} {
		if !strings.Contains(string(data), part) {
			t.Errorf("missing %q", part)
		}
	}
	if strings.Contains(string(data), "/mayak ") {
		t.Fatal("command on a webhook server")
	}
}

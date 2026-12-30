package sshnotify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTelegramButtons(t *testing.T) {
	token := "1234:" + strings.Repeat("x", 30)
	var answered, removed atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RawQuery != "" {
			t.Error("wrong request")
		}
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("missing body")
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/bot"+token+"/") {
		case "sendMessage":
			raw, _ := json.Marshal(body["reply_markup"])
			for _, snippet := range []string{`"text":"Да"`, `"text":"Нет"`, `"text":"Уточнить"`, `"callback_data":"positive"`, `"callback_data":"negative"`, `"url":"https://portal.test/#ssh-request=test"`} {
				if !strings.Contains(string(raw), snippet) {
					t.Error("missing keyboard element")
				}
			}
			fmt.Fprint(w, `{"ok":true,"result":{"message_id":51,"chat":{"type":"private","id":97}}}`)
		case "getUpdates":
			if body["offset"] != float64(44) {
				t.Error("offset lost")
			}
			fmt.Fprint(w, `{"ok":true,"result":[
    {"update_id":44,"callback_query":{"from":{"id":98},"id":"foreign","data":"positive","message":{"message_id":51,"chat":{"type":"private","id":97}}}},
    {"update_id":45,"callback_query":{"from":{"id":97},"id":"group","data":"positive","message":{"message_id":51,"chat":{"type":"group","id":97}}}},
    {"update_id":46,"callback_query":{"from":{"id":97},"id":"valid","data":"negative","message":{"message_id":51,"chat":{"type":"private","id":97}}}}
   ]}`)
		case "answerCallbackQuery":
			answered.Add(1)
			if (body["callback_query_id"] == "valid") != (body["text"] == "rejected") {
				t.Error("incorrect acknowledgement")
			}
			fmt.Fprint(w, `{"ok":true}`)
		case "editMessageReplyMarkup":
			removed.Add(1)
			if body["message_id"] != float64(51) {
				t.Error("wrong message")
			}
			fmt.Fprint(w, `{"ok":true}`)
		default:
			t.Error("unexpected Telegram route")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c, err := NewWithSecrets(Config{PortalURL: "https://portal.test", Telegram: &TelegramConfig{Bot: "MayakBot", API: server.URL, CA: testCA(t, server), Buttons: true}}, Secrets{Telegram: token})
	if err != nil {
		t.Fatal(err)
	}
	card := Card{Text: "test", Link: "https://portal.test/#ssh-request=test", Yes: "positive", No: "negative"}
	r := c.SendCard(t.Context(), Telegram, "97", card)
	if !r.Accepted || r.MessageID != "51" || r.ChatID != "97" {
		t.Fatal("missing message binding")
	}
	calls := 0
	offset, ok := c.TelegramUpdates(t.Context(), 44, func(click Click) Reply {
		calls++
		if click != (Click{Telegram, "97", "97", "51", "negative"}) {
			t.Error("unexpected action")
		}
		return Reply{Text: "rejected", Decided: true}
	})
	if !ok || offset != 47 || calls != 1 || answered.Load() != 3 || removed.Load() != 1 {
		t.Fatal("unexpected callback handling")
	}
}

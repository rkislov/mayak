package sshnotify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const MattermostCallback = "/hooks/ssh/mattermost"

type Card struct {
	Text, Link, Callback string
	Yes, No, Details     string
}

type Click struct {
	Channel, User, ChatID, MessageID, Token string
}

type Reply struct {
	Text     string
	Decided  bool
	Original string
}

func (c *Client) SendCard(ctx context.Context, channel, address string, card Card) Result {
	if !Valid(channel, address) || ctx.Err() != nil {
		return Result{}
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	switch {
	case channel == Telegram && c.http != nil:
		return c.sendTelegram(ctx, address, card.Text, &card)
	case channel == Mattermost && c.mm != nil && validPinned(address):
		return c.mm.send(ctx, address, card.Text, &card)
	}
	return Result{}
}

func (c Card) keyboard() any {
	return map[string]any{"inline_keyboard": [][]map[string]string{{
		{"text": "Да", "callback_data": c.Yes}, {"text": "Нет", "callback_data": c.No}, {"text": "Уточнить", "url": c.Link},
	}}}
}

// Mattermost keeps integration.context on the server. Use distinct random
// values for each action. Never trust an action name supplied by a client.
func (c Card) props(ref string) any {
	button := func(id, name, style, token string) any {
		integration := map[string]any{"url": c.Callback, "context": map[string]string{"ticket": token}}
		if ref != "" {
			// Tayga exposes the command to the client. Never include a
			// webhook ticket or callback URL in this kind of post.
			integration = map[string]any{"context": map[string]string{"command": taygaCommand(name, ref)}}
		}
		return map[string]any{"id": id, "type": "button", "name": name, "style": style, "integration": integration}
	}
	actions := []any{button("allow", "Да", "good", c.Yes), button("deny", "Нет", "danger", c.No), button("details", "Уточнить", "default", c.Details)}
	if ref != "" {
		// Keep guidance near the buttons in clients rendering the attachment.
		return map[string]any{"attachments": []any{map[string]any{
			"color": "#00736d", "text": "«Уточнить» покажет подробности. Запрос останется открытым.", "actions": actions,
		}}}
	}
	_, body, _ := strings.Cut(c.Text, "\n")
	return map[string]any{"attachments": []any{map[string]any{"color": "#00736d", "text": body + "\n\n[Открыть запрос в «Маяке»](" + c.Link + ")", "actions": actions}}}
}

type telegramMessage struct {
	ID   int64 `json:"message_id"`
	Chat struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"chat"`
}

func (c *Client) telegramRequest(ctx context.Context, method string, body any, out any) bool {
	data, err := json.Marshal(body)
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+method, bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	return r.StatusCode == 200 && json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(out) == nil
}

// Poll only a dedicated bot. Authenticated outbound requests avoid an open
// Telegram endpoint and never override an existing webhook.
func (c *Client) TelegramUpdates(ctx context.Context, offset int64, handle func(Click) Reply) (int64, bool) {
	var page struct {
		OK      bool `json:"ok"`
		Updates []struct {
			ID    int64 `json:"update_id"`
			Query struct {
				ID   string `json:"id"`
				Data string `json:"data"`
				From struct {
					ID  int64 `json:"id"`
					Bot bool  `json:"is_bot"`
				} `json:"from"`
				Message telegramMessage `json:"message"`
			} `json:"callback_query"`
		} `json:"result"`
	}
	args := map[string]any{"offset": offset, "timeout": 3, "limit": 20, "allowed_updates": []string{"callback_query"}}
	if c.http == nil || !c.telegramRequest(ctx, "getUpdates", args, &page) || !page.OK {
		return offset, false
	}
	for _, u := range page.Updates {
		if u.ID < offset || ctx.Err() != nil {
			continue
		}
		offset = u.ID + 1
		q := u.Query
		if q.ID == "" {
			continue
		}
		m := q.Message
		reply := Reply{Text: "Запрос недоступен или уже завершён."}
		if m.ID > 0 && m.Chat.Type == "private" && m.Chat.ID > 0 && q.From.ID == m.Chat.ID && !q.From.Bot {
			id := strconv.FormatInt(m.Chat.ID, 10)
			reply = handle(Click{Telegram, id, id, strconv.FormatInt(m.ID, 10), q.Data})
		}
		c.telegramRequest(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": q.ID, "text": reply.Text, "show_alert": true}, &struct{}{})
		if reply.Decided {
			c.telegramRequest(ctx, "editMessageReplyMarkup", map[string]any{"chat_id": m.Chat.ID, "message_id": m.ID, "reply_markup": map[string]any{"inline_keyboard": [][]string{}}}, &struct{}{})
		}
	}
	return offset, true
}

func (c *Client) PollTelegram(ctx context.Context, handle func(Click) Reply) {
	var offset int64
	for ctx.Err() == nil {
		var ok bool
		offset, ok = c.TelegramUpdates(ctx, offset, handle)
		delay := 150 * time.Millisecond
		if !ok {
			delay = 3 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

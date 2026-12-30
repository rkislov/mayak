package sshnotify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	usernamePattern = regexp.MustCompile("^[a-z][a-z0-9._-]{0,63}$")
	mmToken         = regexp.MustCompile("^[A-Za-z0-9._-]{20,192}$")
	mmID            = regexp.MustCompile("^[a-z0-9]{26}$")
)

func validPinned(s string) bool { return strings.HasPrefix(s, "id:") && mmID.MatchString(s[3:]) }

// ValidRecipient accepts user input, never a transport-internal account reference.
func ValidRecipient(ch, address string) bool {
	if ch == Mattermost {
		return usernamePattern.MatchString(address)
	}
	return Valid(ch, address)
}

type mattermostClient struct {
	base, token string
	http        *http.Client
	polls       chan struct{}
}
type mmUser struct {
	Tayga   bool   `json:"-"`
	ID      string `json:"id"`
	Bot     bool   `json:"is_bot"`
	Deleted int64  `json:"delete_at"`
}

// Only fixed API operations are supported. Never follow redirects with the
// bearer token or pass remote response text to the portal or log.
func (m *mattermostClient) call(ctx context.Context, path string, payload, out any) Result {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		method = http.MethodPost
		b, err := json.Marshal(payload)
		if err != nil {
			return Result{}
		}
		body = bytes.NewReader(b)
	}
	request, err := http.NewRequestWithContext(ctx, method, m.base+path, body)
	if err != nil {
		return Result{}
	}
	request.Header.Set("Authorization", "Bearer "+m.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	res, err := m.http.Do(request)
	if err != nil {
		return Result{}
	}
	defer res.Body.Close()
	if u, ok := out.(*mmUser); ok {
		u.Tayga = strings.HasSuffix(res.Header.Get("X-Version-ID"), ".tms-prototype")
	}
	if res.StatusCode == 429 {
		n, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		if n > 120 {
			return Result{}
		}
		return Result{RetryAfter: time.Duration(max(n, 1)) * time.Second}
	}
	if res.StatusCode >= 500 {
		return Result{RetryAfter: time.Second}
	}
	return Result{Accepted: (res.StatusCode == 200 || res.StatusCode == 201) && json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(out) == nil}
}

func (m *mattermostClient) send(ctx context.Context, address, text string, card *Card) Result {
	var bot, recipient mmUser
	if r := m.call(ctx, "/users/me", nil, &bot); !r.Accepted {
		return r
	}
	if !bot.Bot || bot.Deleted != 0 || !mmID.MatchString(bot.ID) {
		return Result{}
	}
	if validPinned(address) {
		recipient.ID = address[3:]
	} else if usernamePattern.MatchString(address) {
		if r := m.call(ctx, "/users/username/"+address, nil, &recipient); !r.Accepted {
			return r
		}
	} else {
		return Result{}
	}
	if recipient.Bot || recipient.Deleted != 0 || !mmID.MatchString(recipient.ID) || recipient.ID == bot.ID {
		return Result{}
	}
	var channel struct{ ID, Type string }
	if r := m.call(ctx, "/channels/direct", []string{bot.ID, recipient.ID}, &channel); !r.Accepted {
		return r
	}
	if channel.Type != "D" || !mmID.MatchString(channel.ID) {
		return Result{}
	}
	var post mmPost
	var ref string
	payload := map[string]any{"channel_id": channel.ID, "message": text}
	if card != nil {
		title, _, _ := strings.Cut(card.Text, "\n")
		payload["message"] = "**" + title + "**"
		if bot.Tayga {
			if r := m.checkCommand(ctx, bot.ID); !r.Accepted {
				return r
			}
			ref = rand.Text()
			// Tayga web renders buttons but ignores the attachment text.
			_, detail, _ := strings.Cut(card.Text, "\n")
			payload["message"] = "**" + title + "**\n" + detail
		} else if strings.HasPrefix(m.token, "tmsbot_") {
			// A proxy stripping Tayga's version header must not cause us
			// to publish private webhook tickets as visible post properties.
			return Result{}
		}
		payload["props"] = card.props(ref)
	}
	r := m.call(ctx, "/posts", payload, &post)
	if !r.Accepted {
		return r
	}
	if !mmID.MatchString(post.ID) {
		return Result{}
	}
	if card != nil {
		result := Result{Accepted: true, ChatID: channel.ID, MessageID: post.ID}
		if ref != "" {
			if post.Channel != channel.ID || post.User != bot.ID || !post.hasCommands(ref) {
				return Result{}
			}
			result.Tayga = &TaygaCard{client: m, chat: channel.ID, user: recipient.ID, post: post.ID, ref: ref, yes: card.Yes, no: card.No, details: card.Details}
		}
		return result
	}
	return Result{Accepted: true, Pinned: "id:" + recipient.ID}
}

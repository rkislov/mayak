package sshnotify

import (
	"context"
	"strings"
	"time"
)

// Tayga delivers a button press as a new post from the authenticated
// member of a DM. The public reference is a locator, never a capability.
type TaygaCard struct {
	client                *mattermostClient
	chat, user, post, ref string
	yes, no, details      string
}

type mmPost struct {
	ID      string `json:"id"`
	Channel string `json:"channel_id"`
	User    string `json:"user_id"`
	Message string `json:"message"`
	Root    string `json:"root_id"`
	Type    string `json:"type"`
	Edited  int64  `json:"edit_at"`
	Deleted int64  `json:"delete_at"`
	Props   struct {
		Attachments []struct {
			Actions []struct {
				ID, Name, Type string
				Integration    struct {
					Context struct{ Command string }
				}
			}
		}
	}
}

func taygaCommand(name, ref string) string {
	return "/mayak " + strings.ToLower(name) + " " + ref
}

// Registration is deliberately an administrator's setup step. Delivering
// a notification must not replace the bot's existing domain-wide command.
func (m *mattermostClient) checkCommand(ctx context.Context, bot string) Result {
	var cmds []struct {
		Trigger string `json:"trigger"`
		Creator string `json:"creator_id"`
		Plugin  string `json:"plugin_id"`
	}
	r := m.call(ctx, "/commands", nil, &cmds)
	if !r.Accepted {
		return r
	}
	for _, cmd := range cmds {
		if cmd.Trigger == "mayak" && cmd.Creator == bot && cmd.Plugin == "tms.bot" {
			return r
		}
	}
	return Result{}
}

func (p mmPost) hasCommands(ref string) bool {
	if len(p.Props.Attachments) != 1 {
		return false
	}
	want := map[string]string{"allow": "Да", "deny": "Нет", "details": "Уточнить"}
	for _, a := range p.Props.Attachments[0].Actions {
		name, ok := want[a.ID]
		if !ok || name != a.Name || a.Type != "button" || a.Integration.Context.Command != taygaCommand(name, ref) {
			return false
		}
		delete(want, a.ID)
	}
	return len(want) == 0
}

func (t *TaygaCard) click(p mmPost) (Click, bool) {
	if p.Channel != t.chat || p.User != t.user || p.Root != "" || p.Type != "" || p.Deleted != 0 || p.Edited != 0 || p.ID == t.post {
		return Click{}, false
	}
	var token string
	switch p.Message {
	case taygaCommand("Да", t.ref):
		token = t.yes
	case taygaCommand("Нет", t.ref):
		token = t.no
	case taygaCommand("Уточнить", t.ref):
		token = t.details
	default:
		return Click{}, false
	}
	return Click{Mattermost, "id:" + t.user, t.chat, t.post, token}, true
}

// Read only messages following this card, in chronological order. Cursor
// pagination avoids depending on the clock of the bot or losing fast clicks.
func (t *TaygaCard) updates(ctx context.Context, cursor string, handle func(Click) Reply) (string, bool, time.Duration) {
	var page struct {
		Order []string
		Posts map[string]mmPost
	}
	select {
	case <-ctx.Done():
		return cursor, true, 0
	case t.client.polls <- struct{}{}:
	}
	defer func() { <-t.client.polls }()
	r := t.client.call(ctx, "/channels/"+t.chat+"/posts?after="+cursor+"&per_page=20", nil, &page)
	if !r.Accepted {
		return cursor, false, max(r.RetryAfter, 3*time.Second)
	}
	for i := len(page.Order) - 1; i >= 0; i-- {
		id := page.Order[i]
		p := page.Posts[id]
		if ctx.Err() != nil || p.ID != id || !mmID.MatchString(id) || p.Channel != t.chat {
			return cursor, false, time.Second
		}
		cursor = id
		click, ok := t.click(p)
		if !ok {
			continue
		}
		reply := handle(click)
		// Tayga has no ephemeral webhooks. Acknowledge in the same DM only.
		if reply.Text != "" {
			t.client.call(ctx, "/posts", map[string]string{"channel_id": t.chat, "message": reply.Text}, &struct{}{})
		}
		if reply.Decided {
			return cursor, true, 0
		}
	}
	return cursor, false, time.Second
}

func (t *TaygaCard) Watch(ctx context.Context, active func() bool, handle func(Click) Reply) {
	cursor := t.post
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if !active() {
			return
		}
		next, done, delay := t.updates(ctx, cursor, handle)
		if done {
			return
		}
		cursor = next
		timer.Reset(delay)
	}
}

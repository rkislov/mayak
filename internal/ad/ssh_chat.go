package ad

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshnotify"
)

// A ticket identifies one action on one delivered private message. Only
// live requests have tickets. They are never put in links, logs or storage.
type chatAction struct {
	contact                                 sshContact
	notice                                  SSHNotice
	chatID, messageID, verb, link, original string
}

func buttons(cfg sshnotify.Config, ch string) bool {
	return ch == sshnotify.Mattermost && cfg.Mattermost != nil && cfg.Mattermost.Buttons ||
		ch == sshnotify.Telegram && cfg.Telegram != nil && cfg.Telegram.Buttons
}

// A destination shared by two portal identities is ambiguous. It may still
// receive generic notifications, but never command details or voting rights.
func (d *sshDelivery) unique(c sshContact) bool {
	for _, other := range d.contacts {
		if other.Channel == c.Channel && other.Address == c.Address && other.Revision != c.Revision && applicable(other, d.profile.Config) {
			return false
		}
	}
	return true
}

func (d *sshDelivery) resetActions(ch string) {
	if d.generation == nil {
		d.generation = map[string]uint64{}
	}
	d.generation[ch]++
	for key, a := range d.actions {
		if a.contact.Channel == ch {
			delete(d.actions, key)
		}
	}
}

func (d *sshDelivery) pruneActions() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for k, a := range d.actions {
		if !now.Before(a.notice.Expires) {
			delete(d.actions, k)
		}
	}
}

func chatField(value string) string {
	// Quote control characters and keep markup inside code spans on Mattermost.
	return strings.ReplaceAll(strconv.Quote(value), "\x60", "\\x60")
}

func (s *sshSession) eventCard(c sshContact, n SSHNotice, portal string) (sshnotify.Card, bool) {
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	var empty sshnotify.Card
	if !g.chat || g.ended || s.ctx.Err() != nil || !time.Now().Before(n.Expires) {
		return empty, false
	}
	title := "Разрешить подключение по SSH?"
	field := func(value string) string {
		safe := chatField(value)
		if c.Channel == sshnotify.Mattermost {
			return "\x60" + safe[1:len(safe)-1] + "\x60"
		}
		return safe
	}
	detail := fmt.Sprintf("Оператор · %s\nСервер · %s\nУчётная запись · %s", field(n.User), field(n.Server), field(s.rec.base.Role))
	if n.Kind == "approval" {
		if !g.live || !g.lead(c.Owner) || g.pending == nil || cardID("ssh-approval/"+g.pending.ID) != n.ID {
			return empty, false
		}
		title = "Разрешить один запуск по SSH?"
		detail += "\nКоманда · " + field(g.pending.Command)
	} else if g.claimed() {
		return empty, false
	}
	text := fmt.Sprintf("Маяк · %s\n%s\nОтвет до %s · № %s", title, detail, n.Expires.UTC().Format("02.01.2006 15:04:05 UTC"), n.ID[:8])
	if len(text) > 4000 {
		return empty, false
	} // never approve a truncated command
	root := strings.TrimSuffix(portal, "/")
	return sshnotify.Card{Text: text, Link: root + "/#ssh-request=" + n.ID, Callback: root + sshnotify.MattermostCallback, Yes: rand.Text(), No: rand.Text(), Details: rand.Text()}, true
}

type cardSender interface {
	SendCard(context.Context, string, string, sshnotify.Card) sshnotify.Result
}

func (d *sshDelivery) sendCard(ctx context.Context, sender cardSender, c sshContact, n SSHNotice, card sshnotify.Card, epoch uint64) sshnotify.Result {
	r := sender.SendCard(ctx, c.Channel, c.Address, card)
	if !r.Accepted || r.MessageID == "" || r.ChatID == "" || ctx.Err() != nil {
		return r
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if epoch != d.generation[c.Channel] || d.contact(contactKey(c.Owner, c.Channel)).Revision != c.Revision || !d.unique(c) {
		return r
	}
	if d.actions == nil {
		d.actions = map[string]*chatAction{}
	}
	add := func(key, verb string) {
		d.actions[key] = &chatAction{contact: c, notice: n, chatID: r.ChatID, messageID: r.MessageID, verb: verb, link: card.Link, original: card.Text}
	}
	add(card.Yes, "yes")
	add(card.No, "no")
	if c.Channel == sshnotify.Mattermost {
		add(card.Details, "details")
	}
	return r
}

func (d *sshDelivery) action(click sshnotify.Click) *chatAction {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.actions[click.Token]
	if a == nil || a.chatID != click.ChatID || a.messageID != click.MessageID || !time.Now().Before(a.notice.Expires) {
		return nil
	}
	c := a.contact
	if c.Channel != click.Channel || c.Address != click.User || !buttons(d.profile.Config, c.Channel) || d.contact(contactKey(c.Owner, c.Channel)).Revision != c.Revision || !d.unique(c) {
		return nil
	}
	return a
}

func (b *Broker) ChatDecision(click sshnotify.Click) sshnotify.Reply {
	unavailable := sshnotify.Reply{Text: "Запрос недоступен или уже завершён."}
	if b == nil || b.Directory == nil || b.Directory.delivery == nil || click.Token == "" || len(click.Token) > 64 {
		return unavailable
	}
	m := b.Directory
	d := m.delivery
	a := d.action(click)
	if a == nil {
		return unavailable
	}
	b.mu.Lock()
	s := b.sshActive[a.notice.Session]
	b.mu.Unlock()
	if s == nil || s.review == nil {
		return unavailable
	}
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	v := a.contact.Owner
	if !g.chat || g.ended || s.ctx.Err() != nil || !s.independent(v) || !b.deliveryRights(v)[dbaudit.SSHScopeID(s.target)] {
		return unavailable
	}
	if _, ok := s.current(m); !ok || d.action(click) != a {
		return unavailable
	}
	if a.notice.Kind == "connection" {
		if g.claimed() || !time.Now().Before(g.until) || cardID("ssh-wait/"+s.rec.base.Session) != a.notice.ID {
			return unavailable
		}
	} else if !g.live || !g.lead(v) || g.pending == nil || !time.Now().Before(g.pending.Expires) || cardID("ssh-approval/"+g.pending.ID) != a.notice.ID || !s.presentLocked(m) {
		return unavailable
	}
	if a.verb == "details" {
		return sshnotify.Reply{Text: "[Открыть запрос в «Маяке»](" + a.link + "). Решение пока не принято."}
	}
	approve := a.verb == "yes"
	via := "Telegram"
	if click.Channel == sshnotify.Mattermost {
		via = "Mattermost"
	}
	result := "Запуск отклонён."
	if a.notice.Kind == "connection" {
		result = "Подключение отклонено."
		if approve {
			result = "Подключение разрешено. Вы ведущий аудитор."
		}
		status := "rejected"
		if approve {
			status = "approved"
		}
		if err := s.observeEvent(status, result+" · "+v.Principal+" · "+via, !approve); err != nil {
			s.loseLocked("error", "Не удалось записать решение аудитора")
			return unavailable
		}
		if approve {
			g.reviewer = v
			g.admin = slices.Contains(b.DomainAdmins, v.Principal)
			g.live = true
			close(g.ready)
		} else {
			g.ended = true
			s.cancel()
		}
		g.notices.notify()
	} else {
		if err := s.decideLocked(g.pending, approve, via); err != nil {
			return unavailable
		}
		if approve {
			result = "Разрешён один запуск."
		}
	}
	d.mu.Lock()
	for k, t := range d.actions {
		if t.notice.ID == a.notice.ID {
			delete(d.actions, k)
		}
	}
	d.mu.Unlock()
	return sshnotify.Reply{Text: result, Decided: true, Original: a.original}
}

// Watch configuration changes without canceling a long poll for each SSH
// event. Only one consumer may own the dedicated Telegram bot at a time.
func (b *Broker) watchTelegram(ctx context.Context) {
	d := b.Directory.delivery
	var active *sshnotify.Client
	var stop func()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	for ctx.Err() == nil {
		changes := b.SSHNoticeChanges()
		d.mu.Lock()
		client, _ := d.sender.(*sshnotify.Client)
		if !buttons(d.profile.Config, sshnotify.Telegram) {
			client = nil
		}
		d.mu.Unlock()
		if client != active {
			if stop != nil {
				stop()
				stop = nil
			}
			active = client
			if client != nil {
				poll, cancel := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { defer close(done); client.PollTelegram(poll, b.ChatDecision) }()
				stop = func() { cancel(); <-done }
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changes:
		}
	}
}

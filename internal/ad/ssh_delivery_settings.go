package ad

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/sshnotify"
)

const deliveryStore = "ssh-notification-settings-v1"

type deliveryProfile struct {
	Revision string
	Config   sshnotify.Config
	Secrets  sshnotify.Secrets
}

// The admin view contains no credentials, test destinations or file paths.
type DeliveryView struct {
	Revision string                     `json:"revision"`
	Portal   string                     `json:"portal"`
	Channels map[string]DeliveryChannel `json:"channels"`
}

type DeliveryChannel struct {
	Buttons   bool   `json:"buttons,omitempty"`
	Address   string `json:"address,omitempty"`
	Mode      string `json:"mode,omitempty"`
	From      string `json:"from,omitempty"`
	Username  string `json:"username,omitempty"`
	Bot       string `json:"bot,omitempty"`
	HasSecret bool   `json:"hasSecret"`
}

// Edits affect only one channel plus the shared portal URL. A missing switch
// cannot silently disable delivery. A test uses a draft without persisting it.
type DeliveryEdit struct {
	Buttons   bool   `json:"buttons"`
	Revision  string `json:"revision"`
	Portal    string `json:"portal"`
	Channel   string `json:"channel"`
	Enabled   *bool  `json:"enabled"`
	Address   string `json:"address"`
	Mode      string `json:"mode"`
	From      string `json:"from"`
	Username  string `json:"username"`
	Bot       string `json:"bot"`
	Secret    string `json:"secret"`
	Recipient string `json:"recipient"`
}

var (
	ErrDeliverySettings = errors.New("проверьте параметры канала и HTTPS-адрес портала")
	ErrNewSecret        = errors.New("введите секрет для новых параметров подключения")
)

func (p deliveryProfile) view() DeliveryView {
	v := DeliveryView{Revision: p.Revision, Portal: p.Config.PortalURL, Channels: map[string]DeliveryChannel{}}
	if s := p.Config.SMTP; s != nil {
		mode := s.Mode
		if mode == "" {
			mode = "starttls"
		}
		v.Channels[sshnotify.Email] = DeliveryChannel{Address: s.Address, Mode: mode, From: s.From, Username: s.Username, HasSecret: s.Username != ""}
	}
	if t := p.Config.Telegram; t != nil {
		v.Channels[sshnotify.Telegram] = DeliveryChannel{Bot: t.Bot, HasSecret: true, Buttons: t.Buttons}
	}
	if m := p.Config.Mattermost; m != nil {
		v.Channels[sshnotify.Mattermost] = DeliveryChannel{Address: m.URL, HasSecret: true, Buttons: m.Buttons}
	}
	return v
}

func (p deliveryProfile) client() (sshSender, error) {
	c := p.Config
	if c.SMTP == nil && c.Telegram == nil && c.Mattermost == nil {
		if c.PortalURL != "" && !sshnotify.ValidPortal(c.PortalURL) {
			return nil, ErrDeliverySettings
		}
		return nil, nil
	}
	return sshnotify.NewWithSecrets(c, p.Secrets)
}

// Work on copies only. Never transfer an existing secret to a different
// endpoint or user. CA files and custom Telegram API hosts are deployment-only.
func (p deliveryProfile) edit(e DeliveryEdit, seed *sshnotify.Config) (deliveryProfile, error) {
	if e.Revision != p.Revision {
		return p, ErrConflict
	}
	if e.Enabled == nil || !sshnotify.ValidPortal(e.Portal) || len(e.Secret) > 4096 || len(e.Address) > 1024 || len(e.Username) > 254 {
		return p, ErrDeliverySettings
	}
	if seed == nil {
		seed = &sshnotify.Config{}
	}
	p.Config.PortalURL = strings.TrimSuffix(e.Portal, "/")
	switch e.Channel {
	case sshnotify.Email:
		if e.Buttons {
			return p, ErrDeliverySettings
		}
		old := p.Config.SMTP
		p.Config.SMTP = nil
		if !*e.Enabled {
			p.Secrets.SMTP = ""
			break
		}
		s := &sshnotify.SMTPConfig{Address: e.Address, Mode: e.Mode, Username: e.Username, From: e.From}
		if seed.SMTP != nil {
			s.CA = seed.SMTP.CA
		}
		if s.Username == "" {
			if e.Secret != "" {
				return p, ErrDeliverySettings
			}
			p.Secrets.SMTP = ""
		} else if e.Secret != "" {
			p.Secrets.SMTP = e.Secret
		} else if old != nil && old.Username == s.Username && old.Address == s.Address && old.CA == s.CA {
			s.PasswordFile = old.PasswordFile
		} else {
			return p, ErrNewSecret
		}
		p.Config.SMTP = s
	case sshnotify.Telegram:
		old := p.Config.Telegram
		p.Config.Telegram = nil
		if !*e.Enabled {
			p.Secrets.Telegram = ""
			break
		}
		t := &sshnotify.TelegramConfig{Bot: e.Bot, Buttons: e.Buttons}
		if seed.Telegram != nil {
			t.CA, t.API = seed.Telegram.CA, seed.Telegram.API
		}
		if e.Secret != "" {
			p.Secrets.Telegram = e.Secret
		} else if old != nil && old.Bot == t.Bot && old.API == t.API && old.CA == t.CA {
			t.TokenFile = old.TokenFile
		} else {
			return p, ErrNewSecret
		}
		p.Config.Telegram = t
	case sshnotify.Mattermost:
		old := p.Config.Mattermost
		p.Config.Mattermost = nil
		if !*e.Enabled {
			p.Secrets.Mattermost = ""
			break
		}
		m := &sshnotify.MattermostConfig{URL: strings.TrimSuffix(e.Address, "/"), Buttons: e.Buttons}
		if seed.Mattermost != nil {
			m.CA = seed.Mattermost.CA
		}
		if e.Secret != "" {
			p.Secrets.Mattermost = e.Secret
		} else if old != nil && strings.TrimSuffix(old.URL, "/") == m.URL && old.CA == m.CA {
			m.TokenFile = old.TokenFile
		} else {
			return p, ErrNewSecret
		}
		p.Config.Mattermost = m
	default:
		return p, ErrDeliverySettings
	}
	p.Revision = rand.Text()
	return p, nil
}

func (b *Broker) DeliverySettings(actor string) (DeliveryView, error) {
	if b == nil || b.Directory == nil || b.Directory.delivery == nil || !b.Directory.CanManageSSH(actor) {
		return DeliveryView{}, ErrHidden
	}
	d := b.Directory.delivery
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.profile.view(), nil
}

func (b *Broker) EditDeliverySettings(ctx context.Context, actor string, done <-chan struct{}, e DeliveryEdit, test bool) (DeliveryView, error) {
	var empty DeliveryView
	if b == nil || b.Directory == nil || b.Directory.delivery == nil || !b.Directory.CanManageSSH(actor) || reviewExpired(done) {
		return empty, ErrHidden
	}
	m := b.Directory
	d := m.delivery
	d.mu.Lock()
	current := d.profile
	d.mu.Unlock()
	next, err := current.edit(e, m.cat.Publisher.SSHNotifications)
	if err != nil {
		return empty, err
	}
	if test && (!*e.Enabled || !sshnotify.ValidRecipient(e.Channel, e.Recipient)) || !test && e.Recipient != "" {
		return empty, ErrDeliverySettings
	}
	sender, err := next.client()
	if err != nil {
		return empty, ErrDeliverySettings
	}
	d.mu.Lock()
	if ctx.Err() != nil || reviewExpired(done) {
		d.mu.Unlock()
		return empty, ErrHidden
	}
	if d.profile.Revision != e.Revision {
		d.mu.Unlock()
		return empty, ErrConflict
	}
	if test {
		key := "test/" + actor + "/" + e.Channel
		now := time.Now()
		if now.Before(d.limits[key]) {
			d.mu.Unlock()
			return empty, ErrSSHThrottle
		}
		d.limits[key] = now.Add(5 * time.Second)
		d.mu.Unlock()
		result := sender.Send(ctx, e.Channel, e.Recipient, "Маяк · Проверка уведомлений SSH\nТестовое сообщение. Никаких действий не требуется.")
		log.Printf("SSH · проверка доставки %s · принято %t · администратор %q", e.Channel, result.Accepted, actor)
		if !result.Accepted {
			return empty, ErrDelivery
		}
		return current.view(), nil
	}
	defer d.mu.Unlock()
	if err = m.writeDeliveryFile(deliveryStore, next); err != nil {
		return empty, ErrDelivery
	}
	d.profile, d.sender = next, sender
	d.resetActions(e.Channel)
	// Verification codes issued through the previous route are no longer valid.
	for k, a := range d.pending {
		if a.contact.Channel == e.Channel {
			delete(d.pending, k)
		}
	}
	b.sshNotices.notify()
	log.Printf("SSH · настройки доставки %s · включено %t · администратор %q", e.Channel, *e.Enabled, actor)
	return next.view(), nil
}

package ad

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/sshnotify"
)

var (
	ErrContact      = errors.New("проверьте канал или адрес получателя")
	ErrConfirmation = errors.New("код неверен или истёк")
	ErrDelivery     = errors.New("не удалось отправить уведомление")
)

type sshSender interface {
	Send(context.Context, string, string, string) sshnotify.Result
}
type sshContact struct {
	Owner                      Visitor
	Channel, Address, Revision string
}
type sshChallenge struct {
	contact  sshContact
	code     string
	done     <-chan struct{}
	expires  time.Time
	attempts int
	sent     bool
}
type sshDelivery struct {
	sender   sshSender
	config   sshnotify.Config
	mu       sync.Mutex
	contacts map[string]sshContact
	pending  map[string]*sshChallenge
	limits   map[string]time.Time
}
type SSHContactEdit struct {
	Action   string `json:"action"`
	Channel  string `json:"channel"`
	Address  string `json:"address,omitempty"`
	Code     string `json:"code,omitempty"`
	Revision string `json:"revision,omitempty"`
}
type SSHChannel struct {
	Channel     string `json:"channel"`
	Destination string `json:"destination,omitempty"`
	Revision    string `json:"revision,omitempty"`
}
type SSHChannels struct {
	Channels []SSHChannel `json:"channels"`
	Bot      string       `json:"bot,omitempty"`
}

const contactStore = "ssh-notifications-v1"

func (m *Manager) loadSSHDelivery() error {
	if m.cat.Publisher == nil || m.cat.Publisher.SSHNotifications == nil {
		return nil
	}
	cfg := *m.cat.Publisher.SSHNotifications
	sender, err := sshnotify.New(cfg)
	if err != nil {
		return err
	}
	d := &sshDelivery{sender: sender, config: cfg, contacts: map[string]sshContact{}, pending: map[string]*sshChallenge{}, limits: map[string]time.Time{}}
	raw, err := os.ReadFile(filepath.Join(m.cat.StateDir, contactStore))
	if err == nil {
		data, err := m.box.Open(nil, nil, raw, []byte(contactStore))
		defer clear(data)
		if err != nil || json.Unmarshal(data, &d.contacts) != nil || d.contacts == nil {
			return errors.New("не удалось открыть контакты аудиторов SSH")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.delivery = d
	return nil
}

// Store only confirmed destinations. Replace the encrypted snapshot before
// publishing any in-memory change. Pending codes never reach disk.
func (m *Manager) saveContacts(contacts map[string]sshContact) error {
	raw, err := json.Marshal(contacts)
	if err != nil {
		return err
	}
	defer clear(raw)
	f, err := os.CreateTemp(m.cat.StateDir, ".ssh-contacts-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(m.box.Seal(nil, nil, raw, []byte(contactStore)))
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(m.cat.StateDir, contactStore)); err != nil {
		return err
	}
	m.delivery.contacts = contacts
	return nil
}
func contactKey(v Visitor, ch string) string {
	return cardID(fmt.Sprintf("ssh-contact/%t/%s/%s/%s", v.Local, v.ObjectID, v.Principal, ch))
}
func (d *sshDelivery) enabled(ch string) bool {
	return ch == sshnotify.Email && d.config.SMTP != nil || ch == sshnotify.Telegram && d.config.Telegram != nil
}
func (b *Broker) SSHChannels(v Visitor, admin bool, done <-chan struct{}) (SSHChannels, error) {
	out := SSHChannels{Channels: []SSHChannel{}}
	m := b.Directory
	if reviewExpired(done) || len(m.sshRights(v, admin)) == 0 {
		return out, ErrHidden
	}
	d := m.delivery
	if d == nil || v.ObjectID == "" {
		return out, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.config.Telegram != nil {
		out.Bot = d.config.Telegram.Bot
	}
	for _, ch := range []string{sshnotify.Email, sshnotify.Telegram} {
		if !d.enabled(ch) {
			continue
		}
		item := SSHChannel{Channel: ch}
		if c, ok := d.contacts[contactKey(v, ch)]; ok {
			item.Revision = c.Revision
			if ch == sshnotify.Email {
				_, domain, _ := strings.Cut(c.Address, "@")
				item.Destination = c.Address[:1] + "…@" + domain
			} else {
				item.Destination = "…" + c.Address[max(len(c.Address)/2, len(c.Address)-4):]
			}
		}
		out.Channels = append(out.Channels, item)
	}
	return out, nil
}
func (b *Broker) EditSSHContact(ctx context.Context, v Visitor, admin bool, done <-chan struct{}, e SSHContactEdit) error {
	m := b.Directory
	d := m.delivery
	if d == nil || v.ObjectID == "" || reviewExpired(done) || len(m.sshRights(v, admin)) == 0 {
		return ErrHidden
	}
	if !d.enabled(e.Channel) {
		return ErrContact
	}
	slot := contactKey(v, e.Channel)
	if e.Action == "start" {
		if !sshnotify.Valid(e.Channel, e.Address) {
			return ErrContact
		}
		return d.begin(ctx, v, done, slot, e)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || reviewExpired(done) || len(m.sshRights(v, admin)) == 0 {
		return ErrHidden
	}
	if e.Revision != d.contacts[slot].Revision {
		return ErrConflict
	}
	contacts := maps.Clone(d.contacts)
	switch e.Action {
	case "confirm":
		a := d.pending[slot]
		if a == nil || !a.sent || a.done != done || !time.Now().Before(a.expires) || a.attempts >= 5 {
			return ErrConfirmation
		}
		a.attempts++
		if subtle.ConstantTimeCompare([]byte(e.Code), []byte(a.code)) != 1 {
			return ErrConfirmation
		}
		contacts[slot] = a.contact
	case "remove":
		if e.Revision == "" {
			return ErrConflict
		}
		delete(contacts, slot)
	default:
		return ErrContact
	}
	if err := m.saveContacts(contacts); err != nil {
		return ErrDelivery
	}
	delete(d.pending, slot)
	log.Printf("SSH · канал уведомлений %s · %s · пользователь %q", e.Channel, e.Action, v.Principal)
	b.sshNotices.notify()
	return nil
}

func (d *sshDelivery) begin(ctx context.Context, v Visitor, done <-chan struct{}, slot string, e SSHContactEdit) error {
	n, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return ErrDelivery
	}
	now := time.Now()
	a := &sshChallenge{contact: sshContact{v, e.Channel, e.Address, rand.Text()}, code: fmt.Sprintf("%08d", n.Int64()), expires: now.Add(5 * time.Minute), done: done}
	dest := cardID("verify/" + e.Channel + "/" + strings.ToLower(e.Address))
	d.mu.Lock()
	if d.contacts[slot].Revision != e.Revision {
		d.mu.Unlock()
		return ErrConflict
	}
	for k, t := range d.limits {
		if !now.Before(t) {
			delete(d.limits, k)
		}
	}
	for k, p := range d.pending {
		if !now.Before(p.expires) || reviewExpired(p.done) {
			delete(d.pending, k)
		}
	}
	if now.Before(d.limits[dest]) || now.Before(d.limits[slot]) {
		d.mu.Unlock()
		return ErrSSHThrottle
	}
	d.limits[dest], d.limits[slot] = now.Add(time.Minute), now.Add(time.Minute)
	d.pending[slot] = a
	d.mu.Unlock()
	msg := "Маяк · подтверждение контакта SSH\nКод " + a.code + " действует 5 минут. Введите его только в портале «Маяка». Если вы не запрашивали код, проигнорируйте сообщение."
	result := d.sender.Send(ctx, e.Channel, e.Address, msg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending[slot] != a {
		return ErrConflict
	}
	if !result.Accepted || reviewExpired(done) {
		delete(d.pending, slot)
		return ErrDelivery
	}
	a.sent = true
	return nil
}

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
	Instance                   string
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
	actions    map[string]*chatAction
	generation map[string]uint64
	sender     sshSender
	profile    deliveryProfile
	mu         sync.Mutex
	contacts   map[string]sshContact
	pending    map[string]*sshChallenge
	limits     map[string]time.Time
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
	if m.cat.Publisher == nil {
		return nil
	}
	d := &sshDelivery{contacts: map[string]sshContact{}, pending: map[string]*sshChallenge{}, limits: map[string]time.Time{}}
	d.profile.Revision = rand.Text()
	if cfg := m.cat.Publisher.SSHNotifications; cfg != nil {
		d.profile.Config = *cfg
	}
	var saved *deliveryProfile
	if err := m.readDeliveryFile(deliveryStore, &saved); err != nil {
		return err
	}
	if saved != nil {
		d.profile = *saved
	}
	var err error
	d.sender, err = d.profile.client()
	if err != nil {
		return err
	}
	if err = m.readDeliveryFile(contactStore, &d.contacts); err != nil || d.contacts == nil {
		return errors.New("не удалось открыть контакты аудиторов SSH")
	}
	m.delivery = d
	return nil
}

func (m *Manager) readDeliveryFile(name string, dst any) error {
	raw, err := os.ReadFile(filepath.Join(m.cat.StateDir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := m.box.Open(nil, nil, raw, []byte(name))
	defer clear(data)
	if err != nil || json.Unmarshal(data, dst) != nil {
		return errors.New("не удалось открыть защищённые настройки уведомлений SSH")
	}
	return nil
}

// Store settings and confirmed contacts separately. The file name binds
// each encrypted snapshot to its purpose. Pending codes never reach disk.
func (m *Manager) writeDeliveryFile(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(raw)
	f, err := os.CreateTemp(m.cat.StateDir, ".ssh-contacts-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(m.box.Seal(nil, nil, raw, []byte(name)))
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(m.cat.StateDir, name)); err != nil {
		return err
	}
	return nil
}
func contactKey(v Visitor, ch string) string {
	return cardID(fmt.Sprintf("ssh-contact/%t/%s/%s/%s", v.Local, v.ObjectID, v.Principal, ch))
}
func enabled(cfg sshnotify.Config, ch string) bool {
	return ch == sshnotify.Email && cfg.SMTP != nil || ch == sshnotify.Telegram && cfg.Telegram != nil || ch == sshnotify.Mattermost && cfg.Mattermost != nil
}

// Mattermost user IDs are scoped to one installation.
func applicable(c sshContact, cfg sshnotify.Config) bool {
	return c.Channel != sshnotify.Mattermost || cfg.Mattermost != nil && strings.TrimSuffix(cfg.Mattermost.URL, "/") == c.Instance
}
func (d *sshDelivery) contact(slot string) sshContact {
	c := d.contacts[slot]
	if !applicable(c, d.profile.Config) {
		return sshContact{}
	}
	return c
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
	cfg := d.profile.Config
	if cfg.Telegram != nil {
		out.Bot = cfg.Telegram.Bot
	}
	for _, ch := range []string{sshnotify.Email, sshnotify.Telegram, sshnotify.Mattermost} {
		if !enabled(cfg, ch) {
			continue
		}
		item := SSHChannel{Channel: ch}
		if c := d.contact(contactKey(v, ch)); c.Revision != "" {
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
	slot := contactKey(v, e.Channel)
	if e.Action == "start" {
		return d.begin(ctx, v, done, slot, e)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || reviewExpired(done) || len(m.sshRights(v, admin)) == 0 {
		return ErrHidden
	}
	if d.sender == nil {
		return ErrHidden
	}
	if !enabled(d.profile.Config, e.Channel) {
		return ErrContact
	}
	if e.Revision != d.contact(slot).Revision {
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
	if err := m.writeDeliveryFile(contactStore, contacts); err != nil {
		return ErrDelivery
	}
	d.contacts = contacts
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
	a := &sshChallenge{contact: sshContact{Owner: v, Channel: e.Channel, Address: e.Address, Revision: rand.Text()}, code: fmt.Sprintf("%08d", n.Int64()), expires: now.Add(5 * time.Minute), done: done}
	dest := cardID("verify/" + e.Channel + "/" + strings.ToLower(e.Address))
	d.mu.Lock()
	if d.sender == nil {
		d.mu.Unlock()
		return ErrHidden
	}
	if !enabled(d.profile.Config, e.Channel) || !sshnotify.ValidRecipient(e.Channel, e.Address) {
		d.mu.Unlock()
		return ErrContact
	}
	sender := d.sender
	if e.Channel == sshnotify.Mattermost {
		a.contact.Instance = strings.TrimSuffix(d.profile.Config.Mattermost.URL, "/")
	}
	if d.contact(slot).Revision != e.Revision {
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
	result := sender.Send(ctx, e.Channel, e.Address, msg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending[slot] != a {
		return ErrConflict
	}
	if !result.Accepted || reviewExpired(done) {
		delete(d.pending, slot)
		return ErrDelivery
	}
	if e.Channel == sshnotify.Mattermost {
		if result.Pinned == "" {
			delete(d.pending, slot)
			return ErrDelivery
		}
		a.contact.Address = result.Pinned
	}
	a.sent = true
	return nil
}

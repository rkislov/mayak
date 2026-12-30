package ad

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/rkislov/mayak/internal/target"
)

// Only the deployment configuration may choose the executable, trust roots,
// outbound destinations and local ports. Browsers supply no filesystem paths.
type Publisher struct {
	Native       *NativeConfig `json:"native,omitempty"`
	Binary       string        `json:"binary"`
	KeyFile      string        `json:"key_file"`
	Ports        []int         `json:"ports"`
	Destinations []destination `json:"destinations"`
}
type destination struct {
	Protocol string `json:"protocol"`
	Target   string `json:"target"`
	Control  bool   `json:"control"`
	CA       string `json:"ca"`
}

type Spec struct {
	Scope
	Name    string `json:"name"`
	Control bool   `json:"control"`
	Auth    string `json:"auth,omitempty"`
	Mouse   string `json:"mouse,omitempty"`
}

type Edit struct {
	Revision string `json:"revision"`
	Original string `json:"original,omitempty"`
	Spec     Spec   `json:"spec"`
	Secret   string `json:"secret,omitempty"`
	Remove   bool   `json:"remove,omitempty"`
}

// These types are only used on disk. The browser never receives ciphertext.
type stored struct {
	Settings
	Publications map[string]publication `json:"publications,omitempty"`
}

type publication struct {
	Spec
	Port     int    `json:"port"`
	Instance string `json:"instance"`
	Sealed   []byte `json:"sealed"`
}

func (p publication) desktop() Desktop { return Desktop{p.Scope, p.Name, p.Control, p.Port} }

func (p publication) binding() []byte {
	return []byte(p.Key() + "\x00" + p.Auth)
}

func address(s string, pattern bool) bool {
	host, port, err := net.SplitHostPort(s)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || n == 0 || s != net.JoinHostPort(host, strconv.Itoa(int(n))) {
		return false
	}
	if pattern && strings.HasPrefix(host, "*.") {
		return target.DNSName(host[2:])
	}
	return host == "localhost" || target.DNSName(host) || net.ParseIP(host) != nil
}

func (p *Publisher) destination(s Spec) (destination, error) {
	var none destination
	if p == nil || !address(s.Target, false) || !clean(s.Name, 100) || s.Name == "" || !clean(s.User, 128) || !clean(s.Domain, 253) || strings.ContainsAny(s.User+s.Domain, "/") {
		return none, errors.New("проверьте название, адрес, порт и учётную запись")
	}
	host, port, _ := net.SplitHostPort(s.Target)
	switch s.Protocol {
	case "rdp":
		if s.User == "" || s.Mouse != "" {
			return none, errors.New("для RDP нужен пользователь и режим входа")
		}
		if _, _, err := target.RDP("rdp", s.Auth, host, s.User, s.Domain); err != nil {
			return none, err
		}
	case "spice":
		if s.User != "" || s.Domain != "" || s.Auth != "" || !(s.Mouse == "auto" || s.Control && (s.Mouse == "absolute" || s.Mouse == "relative")) {
			return none, errors.New("проверьте режим мыши и параметры SPICE")
		}
	default:
		return none, errors.New("выберите RDP или SPICE")
	}
	// First match wins, including its limit on control.
	for _, d := range p.Destinations {
		h, n, _ := net.SplitHostPort(d.Target)
		matches := strings.EqualFold(host, h) || (strings.HasPrefix(h, "*.") && strings.HasSuffix(strings.ToLower(host), strings.ToLower(h[1:])))
		if d.Protocol == s.Protocol && port == n && matches {
			if s.Control && !d.Control {
				return none, errors.New("для этой цели разрешён только просмотр")
			}
			return d, nil
		}
	}
	return none, errors.New("этот адрес, порт или протокол не разрешён на сервере")
}

func clean(s string, limit int) bool {
	return strings.TrimSpace(s) == s && len([]rune(s)) <= limit && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (m *Manager) restore(pubs map[string]publication) error {
	m.publications = make(map[string]publication)
	p := m.cat.Publisher
	if p == nil && len(pubs) == 0 {
		return nil
	}
	if p == nil || !filepath.IsAbs(p.Binary) || !filepath.IsAbs(p.KeyFile) || len(p.Ports) == 0 || len(p.Destinations) == 0 {
		return errors.New("проверьте настройки службы публикации рабочих столов")
	}
	used := map[int]bool{}
	for _, d := range m.cat.Desktops {
		used[d.Port] = true
	}
	for _, port := range p.Ports {
		if port < 1024 || port > 65535 || used[port] {
			return errors.New("нужны уникальные порты публикации от 1024 до 65535")
		}
		used[port] = true
	}
	if p.Native != nil {
		if err := p.Native.validate(used); err != nil {
			return err
		}
	}
	for _, dst := range p.Destinations {
		if (dst.Protocol != "rdp" && dst.Protocol != "spice") || !address(dst.Target, true) || !filepath.IsAbs(dst.CA) {
			return errors.New("проверьте протокол, адрес и CA разрешённой цели")
		}
	}
	if info, err := os.Stat(p.Binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("укажите исполняемый файл mayak-view")
	}
	info, err := os.Lstat(p.KeyFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return errors.New("нужен закрытый файл ключа подключений размером 32 байта")
	}
	key, err := os.ReadFile(p.KeyFile)
	if err != nil || len(key) != 32 {
		return errors.New("не удалось прочитать ключ подключений")
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return err
	}
	m.box, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	for k, v := range pubs {
		_, dup := m.state.Desktops[k]
		if _, err := p.destination(v.Spec); err != nil || dup || k != v.Key() || v.Instance == "" || !used[v.Port] || !slices.Contains(p.Ports, v.Port) {
			return errors.New("сохранённое подключение несовместимо с конфигурацией сервера")
		}
		secret, err := m.box.Open(nil, nil, v.Sealed, v.binding())
		clear(secret)
		if err != nil {
			return errors.New("не удалось открыть секрет подключения. Проверьте ключ сервера")
		}
		delete(used, v.Port)
		m.publications[k] = v
		m.state.Desktops[k] = v.desktop()
	}
	return nil
}

// CheckPort prevents a worker or static link from targeting the portal itself.
func (m *Manager) CheckPort(port int) error {
	used := map[int]bool{port: true}
	for _, d := range m.cat.Desktops {
		if d.Port != 0 && used[d.Port] {
			return errors.New("порты портала и рабочих столов должны различаться")
		}
		used[d.Port] = true
	}
	if p := m.cat.Publisher; p != nil && (slices.Contains(p.Ports, port) || p.Native != nil && slices.Contains(p.Native.Ports, port)) {
		return errors.New("порт портала зарезервирован для рабочего стола")
	}
	return nil
}

func (m *Manager) nextPort() int {
	used := map[int]bool{}
	for _, v := range m.publications {
		used[v.Port] = true
	}
	for _, port := range m.cat.Publisher.Ports {
		if !used[port] {
			return port
		}
	}
	return 0
}

func (m *Manager) Edit(ctx context.Context, e Edit) error {
	if !m.work.TryLock() {
		return ErrBusy
	}
	defer m.work.Unlock()
	if m.cat.Publisher == nil {
		return errors.New("служба публикации не настроена")
	}
	s := m.state.Settings.clone()
	if e.Revision != s.Revision {
		return ErrConflict
	}
	pubs := maps.Clone(m.publications)
	desktops := maps.Clone(m.state.Desktops)
	old, found := pubs[e.Original]
	if (e.Original != "" || e.Remove) && !found {
		return errors.New("подключение отсутствует или задано на сервере")
	}
	delete(pubs, e.Original)
	delete(desktops, e.Original)
	if e.Remove {
		delete(s.Rules, e.Original)
		return m.commit(ctx, s, desktops, pubs)
	}
	if _, err := m.cat.Publisher.destination(e.Spec); err != nil {
		return err
	}
	k := e.Spec.Key()
	if _, dup := desktops[k]; dup {
		return errors.New("такое подключение уже существует")
	}
	for _, d := range desktops {
		if strings.EqualFold(d.Name, e.Spec.Name) {
			return errors.New("выберите другое название рабочего стола")
		}
	}
	changed := !found || k != e.Original || old.Auth != e.Spec.Auth
	v := publication{Spec: e.Spec, Port: old.Port, Sealed: old.Sealed, Instance: old.Instance}
	if !found {
		v.Port = m.nextPort()
		if v.Port == 0 {
			return errors.New("все порты публикации заняты")
		}
	}
	if changed {
		delete(s.Rules, e.Original)
	}
	if !v.Control {
		for id := range s.Rules[k] {
			s.Rules[k][id] = "view"
		}
	}
	if e.Secret != "" || changed {
		if e.Secret == "" || len(e.Secret) > 2048 || v.Protocol == "spice" && len(e.Secret) > 60 || strings.ContainsAny(e.Secret, "\x00\r\n") {
			return errors.New("введите пароль RDP или билет SPICE одной строкой. Для SPICE допустимо до 60 байт")
		}
		v.Sealed = m.box.Seal(nil, nil, []byte(e.Secret), v.binding())
	}
	previous := old.Spec
	previous.Name = v.Name
	if e.Secret != "" || previous != v.Spec {
		v.Instance = rand.Text()
	}
	pubs[k] = v
	desktops[k] = v.desktop()
	return m.commit(ctx, s, desktops, pubs)
}

// Inventory is available only through the administrator API.
type Inventory struct {
	Revision     string          `json:"revision"`
	Entries      map[string]Spec `json:"entries"`
	Destinations []Spec          `json:"destinations"`
	Free         int             `json:"free"`
}

func (m *Manager) Inventory() Inventory {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := Inventory{Revision: m.state.Settings.Revision, Entries: make(map[string]Spec)}
	if p := m.cat.Publisher; p != nil {
		out.Free = len(p.Ports) - len(m.publications)
		for _, d := range p.Destinations {
			out.Destinations = append(out.Destinations, Spec{Scope: Scope{Protocol: d.Protocol, Target: d.Target}, Control: d.Control})
		}
	}
	for k, v := range m.publications {
		out.Entries[k] = v.Spec
	}
	return out
}

type Visitor struct {
	Principal     string
	Authenticated time.Time
	ObjectID      string
}
type Card struct {
	Native    bool   `json:"native,omitempty"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Control   bool   `json:"control"`
	Available bool   `json:"available"`
}

func cardID(k string) string {
	h := sha256.Sum256([]byte(k))
	return hex.EncodeToString(h[:16])
}

// Every list and launch goes through the same current grant check, including
// for administrators. Prevent an old Kerberos ticket from following a reused name.
func (m *Manager) visit(v Visitor, f func(string, Desktop, Grant)) {
	if !m.state.Settings.Enabled || m.state.Error != "" || m.stale(time.Now()) {
		return
	}
	for k, d := range m.state.Desktops {
		g, ok := m.state.Snapshot.policies[k][v.Principal]
		if !ok || !v.Authenticated.After(g.Created) || (v.ObjectID != "" && v.ObjectID != g.ID) || (!g.Expires.IsZero() && !time.Now().Before(g.Expires)) {
			continue
		}
		f(k, d, g)
	}
}
func (m *Manager) Cards(v Visitor) ([]Card, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cards := []Card{}
	var id string
	m.visit(v, func(k string, d Desktop, g Grant) {
		id = g.ID
		p := m.cat.Publisher
		native := p != nil && p.Native != nil && d.Protocol == "rdp" && m.publications[k].Instance != ""
		cards = append(cards, Card{ID: cardID(k), Name: d.Name, Protocol: d.Protocol, Control: g.Operator, Available: d.Port != 0, Native: native})
	})
	slices.SortFunc(cards, func(a, b Card) int { return strings.Compare(a.Name, b.Name) })
	return cards, id
}

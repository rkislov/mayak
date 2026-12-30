package ad

import (
	"bytes"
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

	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/sshgate"
	"github.com/rkislov/mayak/internal/sshnotify"
	"github.com/rkislov/mayak/internal/target"
	"golang.org/x/crypto/ssh"
)

// Only the deployment configuration may choose the executable, trust roots,
// outbound destinations and local ports. Browsers supply no filesystem paths.
type Publisher struct {
	SSHNotifications *sshnotify.Config `json:"ssh_notifications,omitempty"`
	DBeaver          *dbeaver.Config   `json:"dbeaver,omitempty"`
	SSHAudit         *SSHAuditConfig   `json:"ssh_audit,omitempty"`
	Audit            AuditConfig       `json:"audit,omitempty"`
	Native           *NativeConfig     `json:"native,omitempty"`
	DB               *DBConfig         `json:"db,omitempty"`
	SSH              *SSHConfig        `json:"ssh,omitempty"`
	Binary           string            `json:"binary,omitempty"`
	KeyFile          string            `json:"key_file"`
	Ports            []int             `json:"ports,omitempty"`
	Destinations     []destination     `json:"destinations"`
}
type destination struct {
	Contour   string          `json:"contour,omitempty"`
	SSHPolicy *sshgate.Policy `json:"ssh_policy,omitempty"`
	Protocol  string          `json:"protocol"`
	Target    string          `json:"target"`
	Control   bool            `json:"control"`
	CA        string          `json:"ca,omitempty"`
	HostKey   string          `json:"host_key,omitempty"`
	Database  string          `json:"database,omitempty"`
	User      string          `json:"user,omitempty"`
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
	SSHSettings  []byte                 `json:"ssh_settings,omitempty"`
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
	if p == nil || !isDB(s.Protocol) && s.Database != "" || !address(s.Target, false) || !clean(s.Name, 100) || s.Name == "" || !clean(s.User, 128) || !clean(s.Domain, 253) || strings.ContainsAny(s.User+s.Domain, "/") {
		return none, errors.New("проверьте название, адрес, порт и учётную запись")
	}
	host, port, _ := net.SplitHostPort(s.Target)
	switch s.Protocol {
	case "postgres", "mysql":
		if !dbNames(s.Protocol, s.Database, s.User) || s.Domain != "" || s.Auth != "" || s.Mouse != "" {
			return none, errors.New("для СУБД выберите разрешённую базу и роль")
		}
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
	case "ssh":
		if s.User == "" || !s.Control || s.Domain != "" || s.Mouse != "" || (s.Auth != "password" && s.Auth != "key" && (s.Auth != "agent" || p.SSH == nil || p.SSH.MenuPort == 0)) {
			return none, errors.New("для SSH нужны пользователь, право управления и вход по паролю, ключу или агенту через включённое меню SSH")
		}
	default:
		return none, errors.New("выберите RDP, SPICE, SSH, PostgreSQL или MySQL")
	}
	// First match wins, including its limit on control.
	for _, d := range p.Destinations {
		h, n, _ := net.SplitHostPort(d.Target)
		if isDB(s.Protocol) && (s.Database != d.Database || s.User != d.User || s.Target != d.Target) {
			continue
		}
		matches := strings.EqualFold(host, h) || (!LocalProtocol(s.Protocol) && strings.HasPrefix(h, "*.") && strings.HasSuffix(strings.ToLower(host), strings.ToLower(h[1:])))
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

func (s Spec) validateSecret(secret []byte) error {
	if s.Protocol == "ssh" && s.Auth == "agent" {
		if len(secret) != 0 {
			return errors.New("при входе через агент секрет не сохраняется")
		}
		return nil
	}
	if s.Protocol == "ssh" && s.Auth == "key" {
		if len(secret) > 64<<10 || bytes.IndexByte(secret, 0) >= 0 {
			return errors.New("нужен текстовый закрытый ключ SSH размером до 64 КиБ")
		}
		if _, err := ssh.ParsePrivateKey(secret); err != nil {
			return errors.New("нужен закрытый ключ SSH в формате OpenSSH или PEM без пароля")
		}
		return nil
	}
	if s.Protocol == "spice" && len(secret) > 60 {
		return errors.New("для SPICE допустимо до 60 байт")
	}
	if len(secret) == 0 || len(secret) > 2048 || bytes.ContainsAny(secret, "\x00\r\n") {
		return errors.New("введите пароль или билет одной строкой до 2048 байт")
	}
	return nil
}

func (m *Manager) restore(pubs map[string]publication) error {
	m.publications = make(map[string]publication)
	p := m.cat.Publisher
	if p == nil && len(pubs) == 0 {
		return nil
	}
	if p == nil || !filepath.IsAbs(p.KeyFile) || len(p.Destinations) == 0 {
		return errors.New("проверьте настройки службы публикации подключений")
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
	if p.SSH != nil {
		if err := p.SSH.validate(used); err != nil {
			return err
		}
	}
	if p.DB != nil {
		if err := p.DB.validate(used); err != nil {
			return err
		}
	}
	if err := p.validateSSHAudit(); err != nil {
		return err
	}
	dbSeen := map[string]bool{}
	needsViewer := false
	for _, dst := range p.Destinations {
		if len(dst.Contour) > 128 || strings.TrimSpace(dst.Contour) != dst.Contour || strings.IndexFunc(dst.Contour, unicode.IsControl) >= 0 {
			return errors.New("проверьте название контура в destinations")
		}
		if !isDB(dst.Protocol) && (dst.Database != "" || dst.User != "") {
			return errors.New("database и user в destinations применимы только к СУБД")
		}
		switch dst.Protocol {
		case "postgres", "mysql":
			if err := dst.validateDB(dbSeen); err != nil {
				return err
			}
		case "ssh":
			if !dst.Control || !address(dst.Target, false) || dst.CA != "" || !sshgate.ValidFingerprint(dst.HostKey) {
				return errors.New("для SSH нужны точный адрес с портом, control и отпечаток ключа сервера SHA256 без CA")
			}
		case "rdp", "spice":
			needsViewer = true
			if !address(dst.Target, true) || !filepath.IsAbs(dst.CA) || dst.HostKey != "" {
				return errors.New("проверьте адрес и CA разрешённой цели RDP или SPICE")
			}
		default:
			return errors.New("выберите протокол RDP, SPICE, SSH, PostgreSQL или MySQL")
		}
	}
	if needsViewer && len(p.Ports) == 0 {
		return errors.New("укажите порты публикации рабочих столов")
	}
	if needsViewer || p.Native != nil || p.Binary != "" {
		info, err := os.Stat(p.Binary)
		if !filepath.IsAbs(p.Binary) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return errors.New("укажите исполняемый файл mayak-view")
		}
	}
	info, err := os.Lstat(p.KeyFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return errors.New("нужен закрытый файл ключа подключений размером 32 байта")
	}
	key, err := os.ReadFile(p.KeyFile)
	if err != nil || len(key) != 32 {
		return errors.New("не удалось прочитать ключ подключений")
	}
	m.sqlFactKey = factDigest(key, "mayak:sql-facts:v1")
	m.sshFactKey = factDigest(key, "mayak:ssh-facts:v1")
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
		validPort := v.Port == 0 // Terminals and databases run in the broker.
		if !LocalProtocol(v.Protocol) {
			validPort = used[v.Port] && slices.Contains(p.Ports, v.Port)
		}
		if _, err := p.destination(v.Spec); err != nil || dup || k != v.Key() || v.Instance == "" || !validPort {
			return errors.New("сохранённое подключение несовместимо с конфигурацией сервера")
		}
		secret, err := m.box.Open(nil, nil, v.Sealed, v.binding())
		if err == nil {
			err = v.validateSecret(secret)
		}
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
	if p := m.cat.Publisher; p != nil && (slices.Contains(p.Ports, port) ||
		p.Native != nil && slices.Contains(p.Native.Ports, port) ||
		p.SSH != nil && (p.SSH.MenuPort == port || slices.Contains(p.SSH.Ports, port)) ||
		p.DB != nil && slices.Contains(p.DB.Ports, port)) {
		return errors.New("порт портала зарезервирован для подключения")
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
	if LocalProtocol(v.Protocol) {
		v.Port = 0
	} else if v.Port == 0 {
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
		secret := []byte(e.Secret)
		if err := v.validateSecret(secret); err != nil {
			clear(secret)
			return err
		}
		v.Sealed = m.box.Seal(nil, nil, secret, v.binding())
		clear(secret)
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
	Local        bool            `json:"local,omitempty"`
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
		out.Free = len(p.Ports)
		for _, d := range p.Destinations {
			out.Destinations = append(out.Destinations, Spec{Scope: Scope{Protocol: d.Protocol, Target: d.Target, User: d.User, Database: d.Database}, Control: d.Control})
		}
	}
	for k, v := range m.publications {
		out.Entries[k] = v.Spec
		if v.Port != 0 {
			out.Free--
		}
	}
	return out
}

type Visitor struct {
	Local         bool
	Principal     string
	Authenticated time.Time
	ObjectID      string
}
type Card struct {
	SSHVersion      string `json:"ssh_version,omitempty"`
	ChatApproval    bool   `json:"chatApproval,omitempty"`
	RequireObserver bool   `json:"requireObserver,omitempty"`
	Recording       bool   `json:"recording,omitempty"`
	Controlled      bool   `json:"controlled,omitempty"`
	DBeaver         bool   `json:"dbeaver,omitempty"`
	Agent           bool   `json:"agent,omitempty"`
	Database        string `json:"database,omitempty"`
	Native          bool   `json:"native,omitempty"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	Protocol        string `json:"protocol"`
	Control         bool   `json:"control"`
	Available       bool   `json:"available"`
}

func cardID(k string) string {
	h := sha256.Sum256([]byte(k))
	return hex.EncodeToString(h[:16])
}

// Every list and launch goes through the same current grant check, including
// for administrators. Prevent an old Kerberos ticket from following a reused name.
func (m *Manager) visit(v Visitor, f func(string, Desktop, Grant)) {
	if v.Local {
		if m.Local == nil {
			return
		}
		u, ok := m.Local.Current(v.ObjectID)
		if !ok || u.Disabled || v.Principal != "local:"+u.Username {
			return
		}
		for k, p := range m.publications {
			if LocalProtocol(p.Protocol) && slices.Contains(u.Grants, p.Instance) {
				f(k, p.desktop(), Grant{ID: u.ID, Operator: p.Control})
			}
		}
		return
	}
	if !m.state.Settings.Enabled || m.state.Error != "" || m.stale(time.Now()) {
		return
	}
	for k, d := range m.state.Desktops {
		g, ok := m.state.Snapshot.policies[k][v.Principal]
		if !ok || !v.Authenticated.After(g.Created) || (v.ObjectID != "" && v.ObjectID != g.ID) || (!g.Expires.IsZero() && !time.Now().Before(g.Expires)) {
			continue
		}
		if d.Protocol == "ssh" && !g.Operator {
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
		published := p != nil && m.publications[k].Instance != ""
		agent := d.Protocol == "ssh" && m.publications[k].Auth == "agent"
		if agent && !v.Local {
			return
		}
		native := published && !agent && (d.Protocol == "rdp" && p.Native != nil || d.Protocol == "ssh" && p.SSH != nil && len(p.SSH.Ports) > 0 || isDB(d.Protocol) && p.DB != nil)
		available := d.Port != 0 || LocalProtocol(d.Protocol) && published
		desktop := published && isDB(d.Protocol) && p.DBeaver != nil && m.video != nil
		card := Card{DBeaver: desktop, Agent: agent, ID: cardID(k), Database: d.Database, Name: d.Name, Protocol: d.Protocol, Control: g.Operator, Available: available, Native: native}
		if published && d.Protocol == "ssh" {
			dst, err := p.destination(m.publications[k].Spec)
			if err != nil {
				return
			}
			// The initial Kerberos lookup has not pinned the object yet.
			// Evaluate its card against the grant from this same snapshot.
			visitor := v
			visitor.ObjectID = g.ID
			binding := m.sshBindingLocked(dst, visitor)
			card.Recording = binding.recording
			card.ChatApproval = binding.policy.ChatApproval
			card.RequireObserver = binding.policy.RequireObserver
			card.Controlled = binding.policy.Mode == "controlled"
			if binding.recording {
				card.SSHVersion = binding.version
			}
		}
		cards = append(cards, card)
	})
	slices.SortFunc(cards, func(a, b Card) int { return strings.Compare(a.Name, b.Name) })
	return cards, id
}

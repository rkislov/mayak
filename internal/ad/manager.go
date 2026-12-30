package ad

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbvideo"
	"github.com/rkislov/mayak/internal/localuser"
)

// Only the local deployment file can associate a network endpoint with
// a trust anchor and a secret. Neither path is part of the HTTP model.
type connection struct {
	Server       string `json:"server"`
	Reader       string `json:"reader"`
	CA           string `json:"ca"`
	PasswordFile string `json:"password_file"`
}

type Scope struct {
	Protocol string `json:"protocol"`
	Target   string `json:"target"`
	User     string `json:"user,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Database string `json:"database,omitempty"`
}

type Desktop struct {
	Scope
	Name    string `json:"name"`
	Control bool   `json:"control"`
	Port    int    `json:"port,omitempty"`
}

// Key binds stored rights to the actual desktop and target identity, not
// a mutable display name or array index.
func (s Scope) Key() string {
	if isDB(s.Protocol) {
		return s.Protocol + "://" + s.Target + "/" + s.Database + "/" + s.User
	}
	return s.Protocol + "://" + s.Target + "/" + s.Domain + "/" + s.User
}

type catalog struct {
	Publisher   *Publisher   `json:"publisher,omitempty"`
	StateDir    string       `json:"state_dir"`
	Connections []connection `json:"connections"`
	Desktops    []Desktop    `json:"desktops"`
}

type Endpoint struct {
	Server string `json:"server"`
	Reader string `json:"reader"`
}

type Settings struct {
	Endpoint
	Revision string `json:"revision"`
	Enabled  bool   `json:"enabled"`
	Seconds  int    `json:"seconds"`
	// desktop key -> objectGUID -> view or control. Absence denies access.
	Rules map[string]map[string]string `json:"rules"`
}

func (s Settings) clone() Settings {
	s.Rules = maps.Clone(s.Rules)
	for key, rules := range s.Rules {
		s.Rules[key] = maps.Clone(rules)
	}
	return s
}

type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Counts struct {
	View    int `json:"view"`
	Control int `json:"control"`
}

type Snapshot struct {
	Groups     []Group           `json:"groups"`
	Counts     map[string]Counts `json:"counts"`
	Synced     time.Time         `json:"synced"`
	policies   map[string]map[string]Grant
	membership *graph
}

type State struct {
	Settings    Settings           `json:"settings"`
	Realm       string             `json:"realm"`
	Connections []Endpoint         `json:"connections"`
	Desktops    map[string]Desktop `json:"desktops"`
	Snapshot    Snapshot           `json:"snapshot"`
	Error       string             `json:"error,omitempty"`
}

var ErrConflict = errors.New("настройки уже изменены в другой вкладке. Обновите страницу")
var ErrBusy = errors.New("идёт сверка AD. Повторите через несколько секунд")

type Manager struct {
	video         *dbvideo.Store
	Local         *localuser.Store
	cat           catalog
	box           cipher.AEAD
	audit         *dbaudit.Store
	sshAudit      *dbaudit.Store
	sshSettings   atomic.Pointer[sshSettings]
	sqlFactKey    []byte
	sshFactKey    []byte
	simulation    sync.Mutex
	reviewFactors sshFactors
	delivery      *sshDelivery
	publications  map[string]publication
	// Serialize LDAP and persistence, never block serving current decisions
	// behind a slow network call. All published maps are immutable.
	work    sync.Mutex
	mu      sync.RWMutex
	state   State
	attempt time.Time
	fetch   func(context.Context, connection, time.Duration) (*graph, error)
}

func loadJSON(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("неверный формат конфигурации управления AD")
	}
	return nil
}

func OpenManager(path, realm string) (*Manager, error) {
	var c catalog
	if err := loadJSON(path, &c); err != nil {
		return nil, err
	}
	return newManager(c, realm)
}

func newManager(c catalog, realm string) (*Manager, error) {
	if !filepath.IsAbs(c.StateDir) || (realm != "" && len(c.Connections) == 0) || (len(c.Desktops) == 0 && c.Publisher == nil) {
		return nil, errors.New("задайте state_dir, connections и desktops или publisher для управления AD")
	}
	if realm == "" {
		if len(c.Connections) != 0 || len(c.Desktops) != 0 || c.Publisher == nil || c.Publisher.Native != nil {
			return nil, errors.New("без домена AD доступны только управляемые подключения SSH, PostgreSQL и MySQL")
		}
		for _, dst := range c.Publisher.Destinations {
			if !LocalProtocol(dst.Protocol) {
				return nil, errors.New("для публикации RDP и SPICE нужен домен AD")
			}
		}
	}
	if err := os.MkdirAll(c.StateDir, 0700); err != nil {
		return nil, err
	}
	if err := privateDir(c.StateDir); err != nil {
		return nil, err
	}
	m := &Manager{cat: c}
	m.state.Realm = realm
	for _, conn := range c.Connections {
		ep := Endpoint{conn.Server, conn.Reader}
		if ep.Server == "" || ep.Reader == "" || !filepath.IsAbs(conn.CA) || !filepath.IsAbs(conn.PasswordFile) || slices.Contains(m.state.Connections, ep) {
			return nil, errors.New("проверьте подключения AD и абсолютные пути к файлам")
		}
		m.state.Connections = append(m.state.Connections, ep)
	}
	m.state.Desktops = make(map[string]Desktop)
	for _, d := range c.Desktops {
		host, port, err := net.SplitHostPort(d.Target)
		n, portErr := strconv.ParseUint(port, 10, 16)
		_, dup := m.state.Desktops[d.Key()]
		if err != nil || host == "" || portErr != nil || n == 0 || d.Port < 0 || d.Port > 65535 || d.Database != "" || strings.TrimSpace(d.Name) == "" || dup || strings.Contains(d.Target+d.Domain+d.User, "/") ||
			!(d.Protocol == "rdp" && d.User != "" || d.Protocol == "spice" && d.User == "" && d.Domain == "") {
			return nil, errors.New("укажите уникальные рабочие столы RDP с пользователем или SPICE без пользователя")
		}
		m.state.Desktops[d.Key()] = d
	}
	m.fetch = func(ctx context.Context, conn connection, interval time.Duration) (*graph, error) {
		c := config{Server: conn.Server, Reader: conn.Reader, CA: conn.CA, PasswordFile: conn.PasswordFile, Interval: interval.String()}
		s, err := c.connection(realm, nil)
		if err != nil {
			return nil, err
		}
		return s.fetchGraph(ctx)
	}
	var saved stored
	if err := loadJSON(m.path(), &saved); errors.Is(err, os.ErrNotExist) {
		saved.Settings = Settings{Revision: "initial", Seconds: 60, Rules: make(map[string]map[string]string)}
		if len(m.state.Connections) != 0 {
			saved.Endpoint = m.state.Connections[0]
		}
	} else if err != nil {
		return nil, err
	}
	if err := m.restore(saved.Publications); err != nil {
		return nil, err
	}
	if _, err := m.validate(saved.Settings, m.state.Desktops); err != nil {
		return nil, err
	}
	m.state.Settings = saved.Settings
	if err := m.restoreSSHSettings(saved.SSHSettings); err != nil {
		return nil, err
	}
	if err := m.loadSSHDelivery(); err != nil {
		return nil, err
	}
	if err := m.openAudit(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) path() string { return filepath.Join(m.cat.StateDir, "settings.json") }

func (m *Manager) State() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.state
	st.Settings = st.Settings.clone()
	st.Desktops = maps.Clone(st.Desktops)
	st.Connections = slices.Clone(st.Connections)
	st.Snapshot.Groups = slices.Clone(st.Snapshot.Groups)
	st.Snapshot.Counts = maps.Clone(st.Snapshot.Counts)
	st.Snapshot.policies = nil
	st.Snapshot.membership = nil
	if m.stale(time.Now()) && st.Error == "" {
		st.Error = "Срок действия сверки истёк. Доступ приостановлен"
	}
	return st
}

func (m *Manager) stale(now time.Time) bool {
	cfg := m.state.Settings
	return cfg.Enabled && now.Sub(m.state.Snapshot.Synced) > time.Duration(cfg.Seconds+25)*time.Second
}

func (m *Manager) validate(s Settings, desktops map[string]Desktop) (connection, error) {
	if s.Seconds < 5 || s.Seconds > 900 || s.Rules == nil || s.Revision == "" {
		return connection{}, errors.New("укажите период от 5 до 900 секунд и правила доступа")
	}
	if len(m.state.Connections) == 0 {
		if s.Enabled || len(s.Rules) != 0 || s.Endpoint != (Endpoint{}) {
			return connection{}, errors.New("для синхронизации и правил AD настройте домен и подключение")
		}
		return connection{}, nil
	}
	idx := slices.Index(m.state.Connections, s.Endpoint)
	if idx < 0 {
		return connection{}, errors.New("выберите доверенное подключение AD")
	}
	for key, rules := range s.Rules {
		d, ok := desktops[key]
		if !ok || rules == nil {
			return connection{}, errors.New("неизвестный рабочий стол или неверный список правил")
		}
		for id, role := range rules {
			allowed := role == "view" && d.Protocol != "ssh" || role == "control" && d.Control
			if !validID(id) || strings.ToLower(id) != id || !allowed {
				return connection{}, errors.New("недопустимая группа или роль для подключения")
			}
		}
	}
	return m.cat.Connections[idx], nil
}

func (m *Manager) evaluate(ctx context.Context, s Settings, desktops map[string]Desktop) (Snapshot, error) {
	if len(m.state.Connections) == 0 {
		return Snapshot{}, errors.New("подключение AD не настроено")
	}
	conn, err := m.validate(s, desktops)
	if err != nil {
		return Snapshot{}, err
	}
	g, err := m.fetch(ctx, conn, time.Duration(s.Seconds)*time.Second)
	if err != nil {
		return Snapshot{}, err
	}
	result := Snapshot{
		Groups: []Group{}, Counts: make(map[string]Counts), Synced: time.Now().UTC(),
		policies: make(map[string]map[string]Grant), membership: g,
	}
	for id, name := range g.names {
		if name == "" {
			return Snapshot{}, badEntry
		}
		result.Groups = append(result.Groups, Group{id, name})
	}
	slices.SortFunc(result.Groups, func(a, b Group) int { return strings.Compare(a.Name, b.Name) })
	for key := range desktops {
		roles := make(map[string]bool)
		for id, role := range s.Rules[key] {
			roles[id] = role == "control"
		}
		grants, err := g.resolve(m.state.Realm, roles, result.Synced)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%s — %w", desktops[key].Name, err)
		}
		var counts Counts
		for _, grant := range grants {
			if grant.Operator {
				counts.Control++
			} else {
				counts.View++
			}
		}
		result.Counts[key] = counts
		result.policies[key] = grants
	}
	return result, nil
}

// Preview never publishes decisions or changes the live sync status.
func (m *Manager) Preview(ctx context.Context, s Settings) (Snapshot, error) {
	if !m.work.TryLock() {
		return Snapshot{}, ErrBusy
	}
	defer m.work.Unlock()
	if s.Revision != m.state.Settings.Revision {
		return Snapshot{}, ErrConflict
	}
	return m.evaluate(ctx, s, m.state.Desktops)
}

func (m *Manager) Save(ctx context.Context, s Settings) error {
	if !m.work.TryLock() {
		return ErrBusy
	}
	defer m.work.Unlock()
	if s.Revision != m.state.Settings.Revision {
		return ErrConflict
	}
	return m.commit(ctx, s, m.state.Desktops, m.publications)
}

// Call with work held. Persist rules and connection versions as one transaction.
func (m *Manager) commit(ctx context.Context, s Settings, desktops map[string]Desktop, pubs map[string]publication) error {
	var result Snapshot
	var err error
	if s.Enabled {
		result, err = m.evaluate(ctx, s, desktops)
	} else {
		_, err = m.validate(s, desktops)
	}
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	s.Revision = rand.Text()
	next := stored{Settings: s, Publications: pubs}
	if policy := m.sshSettings.Load(); policy != nil {
		next.SSHSettings = policy.sealed
	}
	if err = m.persist(next); err != nil {
		return errors.New("не удалось сохранить настройки AD на сервере")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Desktops = desktops
	m.publications = pubs
	m.state.Settings = s.clone()
	m.state.Snapshot = result
	m.state.Error = ""
	m.attempt = time.Now()
	return nil
}

func (m *Manager) persist(s stored) error {
	f, err := os.CreateTemp(m.cat.StateDir, ".ad-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), m.path())
}

func (m *Manager) Sync(ctx context.Context) error {
	if !m.work.TryLock() {
		return ErrBusy
	}
	defer m.work.Unlock()
	return m.refresh(ctx)
}

func (m *Manager) refresh(ctx context.Context) error {
	s := m.state.Settings
	if !s.Enabled {
		return errors.New("включите синхронизацию и сохраните настройки")
	}
	result, err := m.evaluate(ctx, s, m.state.Desktops)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attempt = time.Now()
	if err != nil {
		m.state.Error = err.Error()
		log.Printf("Сверка AD не удалась (%v)", err)
	} else {
		m.state.Error = ""
		m.state.Snapshot = result
	}
	return err
}

func (m *Manager) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !m.work.TryLock() {
				continue
			}
			s := m.state.Settings
			if s.Enabled && time.Since(m.attempt) >= time.Duration(s.Seconds)*time.Second {
				m.refresh(ctx)
			}
			m.work.Unlock()
		}
	}
}

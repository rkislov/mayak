package ad

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshgate"
	"github.com/rkislov/mayak/internal/sshgate/operation"
)

// SSHServerPolicy covers every login and client for one exact catalog host:port.
// Host keys, credentials and the list of destinations never come from the editor.
type SSHServerPolicy struct {
	Target string `json:"target"`
	sshgate.Policy
}

type SSHSettingsEdit struct {
	Revision  string            `json:"revision"`
	Enabled   *bool             `json:"enabled"`
	Reviewers []string          `json:"reviewers"`
	Servers   []SSHServerPolicy `json:"servers"`
}

type SSHServerView struct {
	SSHServerPolicy
	Names  []string `json:"names"`
	Active int      `json:"active"`
}

type SSHReviewer struct {
	Principal string `json:"principal"`
	Admin     bool   `json:"admin"`
}

type SSHOperation struct {
	Name  string `json:"name"`
	Usage string `json:"usage"`
}

type SSHSettingsView struct {
	Revision   string          `json:"revision"`
	Enabled    bool            `json:"enabled"`
	Required   bool            `json:"required"`
	Reviewers  []string        `json:"reviewers"`
	Candidates []SSHReviewer   `json:"candidates"`
	Operations []SSHOperation  `json:"operations"`
	Servers    []SSHServerView `json:"servers"`
}

// Only the encrypted representation of this immutable snapshot goes to disk.
// Local grants are pinned to an account version, not a reusable username.
type sshSettings struct {
	Revision  string
	Enabled   bool
	Reviewers []string
	LocalIDs  map[string]string
	Servers   []SSHServerPolicy
	sealed    []byte
}

const settingsDomain = "mayak:ssh-settings:v1"

func (m *Manager) restoreSSHSettings(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	bad := errors.New("не удалось проверить сохранённые настройки SSH")
	if m.box == nil || m.cat.Publisher == nil {
		return bad
	}
	raw, err := m.box.Open(nil, nil, data, []byte(settingsDomain))
	if err != nil {
		return bad
	}
	defer clear(raw)
	var cfg sshSettings
	if json.Unmarshal(raw, &cfg) != nil || cfg.Revision == "" || cfg.Enabled && len(cfg.Reviewers) == 0 {
		return bad
	}
	// A deployment that now mandates capture supersedes an earlier opt-out.
	if !cfg.Enabled && m.cat.Publisher.SSHAudit != nil {
		return nil
	}
	for _, s := range cfg.Servers {
		if s.Mode == "" || s.Validate() != nil {
			return bad
		}
	}
	cfg.sealed = data
	m.sshSettings.Store(&cfg)
	return nil
}

func (m *Manager) sshRecordingEnabled() bool {
	if cfg := m.sshSettings.Load(); cfg != nil {
		return cfg.Enabled
	}
	return m.cat.Publisher != nil && m.cat.Publisher.SSHAudit != nil
}

func (m *Manager) sshAccess(d destination) (bool, sshgate.Policy) {
	p := m.cat.Publisher
	if cfg := m.sshSettings.Load(); cfg != nil {
		for _, s := range cfg.Servers {
			if s.Target == d.Target {
				return cfg.Enabled, s.Policy
			}
		}
		return cfg.Enabled, p.sshPolicy(d)
	}
	return p.SSHAudit != nil, p.sshPolicy(d)
}

func (m *Manager) boundReviewer(name, id string) bool {
	if m.Local == nil || id == "" {
		return false
	}
	u, ok := m.Local.Current(id)
	return ok && name == "local:"+u.Username
}

// SSHObserver grants read-only access to explicitly assigned local identities.
// Older catalogs name administrators only, so they cannot grant a new role.
func (m *Manager) SSHObserver(v Visitor) bool {
	cfg := m.sshSettings.Load()
	return v.Local && cfg != nil && v.ObjectID != "" && cfg.LocalIDs[v.Principal] == v.ObjectID && m.boundReviewer(v.Principal, v.ObjectID)
}

// The HTTP layer also requires a current administrator session. Policy managers
// are a deployment decision independent of the editable list of reviewers.
func (m *Manager) CanManageSSH(admin string) bool {
	if m == nil || m.sshAudit == nil || admin == "" {
		return false
	}
	base := m.cat.Publisher.SSHAudit
	if base == nil {
		return true
	}
	managers := base.Managers
	if len(managers) == 0 {
		managers = base.Reviewers
	}
	return slices.Contains(managers, admin)
}

func (b *Broker) SSHConfiguration(admin string) (SSHSettingsView, error) {
	m := b.Directory
	if !m.CanManageSSH(admin) {
		return SSHSettingsView{}, ErrHidden
	}
	if !m.work.TryLock() {
		return SSHSettingsView{}, ErrBusy
	}
	defer m.work.Unlock()
	view, _ := b.sshConfiguration()
	return view, nil
}

// Called with m.work held. The revision covers the roster, target catalog,
// connection names and rules, but never changes due to session activity.
func (b *Broker) sshConfiguration() (SSHSettingsView, map[string]string) {
	m := b.Directory
	p := m.cat.Publisher
	v := SSHSettingsView{Enabled: m.sshRecordingEnabled(), Required: p.SSHAudit != nil,
		Reviewers: []string{}, Candidates: []SSHReviewer{}, Servers: []SSHServerView{}}
	ids := map[string]string{}
	userRev := ""
	if m.Local != nil {
		users := m.Local.List()
		userRev = users.Revision
		for _, u := range users.Users {
			if u.Disabled {
				continue
			}
			name := "local:" + u.Username
			ids[name] = u.ID
			v.Candidates = append(v.Candidates, SSHReviewer{name, u.Admin})
		}
	}
	for _, name := range b.DomainAdmins {
		if name == "" || strings.HasPrefix(name, "local:") {
			continue
		}
		ids[name] = ""
		v.Candidates = append(v.Candidates, SSHReviewer{name, true})
	}
	slices.SortFunc(v.Candidates, func(a, b SSHReviewer) int { return strings.Compare(a.Principal, b.Principal) })
	rev := "initial"
	if cfg := m.sshSettings.Load(); cfg != nil {
		rev = cfg.Revision
		for _, name := range cfg.Reviewers {
			// Never silently reassign a grant on a password reset, edit or
			// recreation. A fresh account must be checked explicitly.
			if bound := cfg.LocalIDs[name]; bound != "" && ids[name] != "" && ids[name] != bound {
				continue
			}
			v.Reviewers = append(v.Reviewers, name)
		}
	} else if p.SSHAudit != nil {
		for _, name := range p.SSHAudit.Reviewers {
			// In a legacy catalog only administrators have this permission.
			if slices.ContainsFunc(v.Candidates, func(c SSHReviewer) bool { return c.Principal == name && !c.Admin }) {
				continue
			}
			v.Reviewers = append(v.Reviewers, name)
		}
	}
	for _, name := range operation.Names() {
		v.Operations = append(v.Operations, SSHOperation{name, operation.Usage(name)})
	}
	names := map[string][]string{}
	for _, pub := range m.publications {
		if pub.Protocol == "ssh" {
			k := strings.ToLower(pub.Target)
			names[k] = append(names[k], pub.Name)
		}
	}
	for _, d := range p.Destinations {
		if d.Protocol != "ssh" {
			continue
		}
		_, policy := m.sshAccess(d)
		if policy.Mode == "" {
			policy.Mode = "interactive"
		}
		policy.Allow = append([]string{}, policy.Allow...)
		policy.Deny = append([]string{}, policy.Deny...)
		policy.Alert = append([]string{}, policy.Alert...)
		list := append([]string{}, names[strings.ToLower(d.Target)]...)
		slices.Sort(list)
		v.Servers = append(v.Servers, SSHServerView{SSHServerPolicy: SSHServerPolicy{Target: d.Target, Policy: policy}, Names: list})
	}
	slices.SortFunc(v.Servers, func(a, b SSHServerView) int { return strings.Compare(a.Target, b.Target) })
	raw, _ := json.Marshal([]any{rev, userRev, m.state.Settings.Revision, v})
	sum := sha256.Sum256(raw)
	v.Revision = hex.EncodeToString(sum[:])
	b.mu.Lock()
	for _, s := range b.sshActive {
		if s.ctx.Err() != nil {
			continue
		}
		for i := range v.Servers {
			if v.Servers[i].Target == s.target {
				v.Servers[i].Active++
				break
			}
		}
	}
	b.mu.Unlock()
	return v, ids
}

func validateSSHSettings(e SSHSettingsEdit, view SSHSettingsView, ids map[string]string) (*sshSettings, error) {
	if e.Revision != view.Revision {
		return nil, ErrConflict
	}
	if e.Enabled == nil || e.Reviewers == nil || e.Servers == nil || len(e.Servers) != len(view.Servers) {
		return nil, errors.New("укажите режим записи, аудиторов и параметры каждой цели SSH")
	}
	if view.Required && !*e.Enabled {
		return nil, errors.New("обязательная запись задана в каталоге сервера")
	}
	if *e.Enabled && len(e.Reviewers) == 0 {
		return nil, errors.New("назначьте хотя бы одного аудитора")
	}
	cfg := &sshSettings{Revision: rand.Text(), Enabled: *e.Enabled, LocalIDs: map[string]string{}, Reviewers: slices.Clone(e.Reviewers)}
	slices.Sort(cfg.Reviewers)
	for i, name := range cfg.Reviewers {
		id, ok := ids[name]
		if !ok || i > 0 && cfg.Reviewers[i-1] == name {
			return nil, errors.New("выберите действующих аудиторов без повторений")
		}
		if id != "" {
			cfg.LocalIDs[name] = id
		}
	}
	remaining := map[string]bool{}
	for _, s := range view.Servers {
		remaining[s.Target] = true
	}
	for _, s := range e.Servers {
		if !remaining[s.Target] {
			return nil, errors.New("неизвестный или повторяющийся адрес SSH")
		}
		delete(remaining, s.Target)
		if s.Mode == "" || s.Allow == nil || s.Deny == nil || s.Alert == nil {
			return nil, errors.New("для каждого узла нужны режим и три списка правил")
		}
		if !cfg.Enabled && (s.Mode != "interactive" || len(s.Alert) > 0) {
			return nil, errors.New("для строгого режима и оповещений включите запись")
		}
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("%s — проверьте режим и списки команд. В строгом режиме нужна хотя бы одна допустимая операция. Имена не должны повторяться или содержать аргументы", s.Target)
		}
		s.Allow = slices.Clone(s.Allow)
		s.Deny = slices.Clone(s.Deny)
		s.Alert = slices.Clone(s.Alert)
		cfg.Servers = append(cfg.Servers, s)
	}
	slices.SortFunc(cfg.Servers, func(a, b SSHServerPolicy) int { return strings.Compare(a.Target, b.Target) })
	return cfg, nil
}

func (b *Broker) SaveSSHConfiguration(ctx context.Context, admin string, edit SSHSettingsEdit) (SSHSettingsView, error) {
	var zero SSHSettingsView
	m := b.Directory
	if !m.CanManageSSH(admin) {
		return zero, ErrHidden
	}
	if !m.work.TryLock() {
		return zero, ErrBusy
	}
	defer m.work.Unlock()
	current, ids := b.sshConfiguration()
	cfg, err := validateSSHSettings(edit, current, ids)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return zero, err
	}
	cfg.sealed = m.box.Seal(nil, nil, raw, []byte(settingsDomain))
	clear(raw)
	// Journal the intent before replacing the file. A failed write must
	// neither publish a new snapshot nor disconnect live users.
	change := dbaudit.Event{Session: cardID("ssh-policy/" + time.Now().UTC().Format("2006-01-02") + "/" + admin),
		Protocol: "ssh", Kind: "policy", Client: "web", User: admin, Connection: cardID(cfg.Revision)}
	logChange := func(status, message string) error {
		change.Status, change.Message, change.Alert = status, message, status == "error"
		return m.sshAudit.Append(change)
	}
	if logChange("pending", "Запрошено изменение настроек аудита SSH") != nil {
		return zero, ErrSSHAudit
	}
	if err = m.persist(stored{Settings: m.state.Settings, Publications: m.publications, SSHSettings: cfg.sealed}); err != nil {
		_ = logChange("error", "Не удалось сохранить настройки SSH")
		return zero, ErrSSHAudit
	}
	b.mu.Lock()
	m.sshSettings.Store(cfg)
	b.reconcileSSHPoliciesLocked()
	b.mu.Unlock()
	mode := "только подключения"
	if cfg.Enabled {
		mode = "полная запись"
	}
	msg := fmt.Sprintf("Сохранены настройки SSH · %s · серверов %d · аудиторов %d", mode, len(cfg.Servers), len(cfg.Reviewers))
	if logChange("ok", msg) != nil {
		log.Printf("SSH · сбой записи подтверждения изменения %s", change.Connection)
	}
	out, _ := b.sshConfiguration()
	return out, nil
}

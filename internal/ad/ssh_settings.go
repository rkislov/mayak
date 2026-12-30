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
	Target             string           `json:"target"`
	Reviewers          []string         `json:"reviewers"`
	Groups             []string         `json:"groups"`
	CommandRules       []SSHCommandRule `json:"commandRules"`
	RequireCommandRule bool             `json:"requireCommandRule"`
	sshgate.Policy
}

type SSHSettingsEdit struct {
	Revision string            `json:"revision"`
	Enabled  *bool             `json:"enabled"`
	Servers  []SSHServerPolicy `json:"servers"`
}

type SSHServerView struct {
	Contour string `json:"contour,omitempty"`
	SSHServerPolicy
	Names  []string `json:"names"`
	Active int      `json:"active"`
}

type SSHReviewer struct {
	Principal string `json:"principal"`
	Admin     bool   `json:"admin"`
}

type SSHSettingsView struct {
	Revision    string               `json:"revision"`
	Enabled     bool                 `json:"enabled"`
	Required    bool                 `json:"required"`
	Groups      []Group              `json:"groups"`
	GroupsStale bool                 `json:"groupsStale"`
	Candidates  []SSHReviewer        `json:"candidates"`
	Operations  []operation.Template `json:"operations"`
	Servers     []SSHServerView      `json:"servers"`
}

// Only the encrypted representation of this immutable snapshot goes to disk.
// Local grants are pinned to an account version, not a reusable username.
type sshSettings struct {
	Revision  string
	Enabled   bool
	Version   int
	Reviewers []string `json:"Reviewers,omitempty"` // Old global grants, used only during migration.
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
	if json.Unmarshal(raw, &cfg) != nil || cfg.Revision == "" || (cfg.Version != 0 && cfg.Version != 2 && cfg.Version != 3 && cfg.Version != 4 && cfg.Version != 5 && cfg.Version != 6) {
		return bad
	}
	// A legacy snapshot granted access to all its destinations. Migrate
	// only those addresses, retaining the original local account bindings.
	for i := range cfg.Servers {
		s := &cfg.Servers[i]
		if cfg.Version == 0 {
			s.Reviewers = append([]string{}, cfg.Reviewers...)
			s.Groups = []string{}
		}
		if cfg.Version < 3 {
			s.CommandRules = []SSHCommandRule{}
			s.RequireCommandRule = false
		}
		if cfg.Version < 4 {
			s.Catalog = nil
			for _, name := range s.Allow {
				if !operation.Legacy(name) {
					return bad
				}
			}
			s.Catalog = s.Catalog.Complete(s.Allow)
		}
		if cfg.Version < 5 {
			s.Approval = []string{}
			s.RequireObserver = false
		}
		if s.Approval == nil || s.NeedsReview() && !cfg.Enabled || cfg.Version < 6 && s.ChatApproval {
			return bad
		}
		if !s.Catalog.Covers(s.Allow) {
			return bad
		}
		if err := s.checkCommandRules(cfg.LocalIDs); err != nil {
			return bad
		}
		if s.Mode == "" || s.Validate() != nil || s.Reviewers == nil || s.Groups == nil ||
			cfg.Enabled && len(s.Reviewers)+len(s.Groups) == 0 {
			return bad
		}
	}
	cfg.Reviewers = nil
	cfg.sealed = data
	m.sshSettings.Store(&cfg)
	return nil
}

func (m *Manager) sshRecordingEnabled() bool {
	if cfg := m.sshSettings.Load(); cfg != nil {
		return cfg.Enabled || m.cat.Publisher.SSHAudit != nil
	}
	return m.cat.Publisher != nil && m.cat.Publisher.SSHAudit != nil
}

func (m *Manager) sshAccess(d destination) (bool, sshgate.Policy) {
	record, server := m.sshServer(d, m.sshSettings.Load())
	return record, server.Policy
}

// Resolve both the baseline policy and its restrictions from one snapshot.
func (m *Manager) sshServer(d destination, cfg *sshSettings) (bool, SSHServerPolicy) {
	p := m.cat.Publisher
	if cfg != nil && (cfg.Enabled || p.SSHAudit == nil) {
		for _, s := range cfg.Servers {
			if s.Target == d.Target {
				return cfg.Enabled, s
			}
		}
		return cfg.Enabled, SSHServerPolicy{Target: d.Target, Policy: p.sshPolicy(d)}
	}
	// Mandatory recording overrides a previously saved opt-out.
	return p.SSHAudit != nil, SSHServerPolicy{Target: d.Target, Policy: p.sshPolicy(d)}
}

func (m *Manager) boundReviewer(name, id string) bool {
	if m.Local == nil || id == "" {
		return false
	}
	u, ok := m.Local.Current(id)
	return ok && name == "local:"+u.Username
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
		Candidates: []SSHReviewer{}, Servers: []SSHServerView{}}
	v.Groups, v.GroupsStale = m.sshGroupOptions()
	if v.Groups == nil {
		v.Groups = []Group{}
	}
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
	byTarget := map[string]SSHServerPolicy{}
	var defaults []string
	if cfg := m.sshSettings.Load(); cfg != nil {
		rev = cfg.Revision
		for _, server := range cfg.Servers {
			server.Reviewers = slices.DeleteFunc(slices.Clone(server.Reviewers), func(name string) bool {
				// Do not preselect a reused login after account edits.
				return ids[name] != "" && cfg.LocalIDs[name] != ids[name]
			})
			server.CommandRules = cloneCommandRules(server.CommandRules)
			for i, r := range server.CommandRules {
				if r.Kind == "local" && (ids[r.Subject] == "" || ids[r.Subject] != cfg.LocalIDs[r.Subject]) {
					server.CommandRules[i].Obsolete = true
				}
			}
			byTarget[server.Target] = server
		}
	} else if p.SSHAudit != nil {
		for _, name := range p.SSHAudit.Reviewers {
			if !slices.ContainsFunc(v.Candidates, func(c SSHReviewer) bool { return c.Principal == name && !c.Admin }) {
				defaults = append(defaults, name)
			}
		}
	}
	v.Operations = operation.Templates()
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
		policy.Catalog = policy.Catalog.Complete(policy.Allow)
		policy.Allow = append([]string{}, policy.Allow...)
		policy.Deny = append([]string{}, policy.Deny...)
		policy.Alert = append([]string{}, policy.Alert...)
		policy.Approval = append([]string{}, policy.Approval...)
		list := append([]string{}, names[strings.ToLower(d.Target)]...)
		slices.Sort(list)
		server, ok := byTarget[d.Target]
		if !ok {
			server.Reviewers = defaults
			server.CommandRules = []SSHCommandRule{}
		}
		server.Target, server.Policy = d.Target, policy
		server.Reviewers = append([]string{}, server.Reviewers...)
		server.Groups = append([]string{}, server.Groups...)
		v.Servers = append(v.Servers, SSHServerView{SSHServerPolicy: server, Names: list, Contour: d.Contour})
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
	if e.Enabled == nil || e.Servers == nil || len(e.Servers) != len(view.Servers) {
		return nil, errors.New("укажите режим записи, аудиторов и параметры каждой цели SSH")
	}
	if view.Required && !*e.Enabled {
		return nil, errors.New("обязательная запись задана в каталоге сервера")
	}
	cfg := &sshSettings{Version: 6, Revision: rand.Text(), Enabled: *e.Enabled, LocalIDs: map[string]string{}, Servers: []SSHServerPolicy{}}
	groups := map[string]bool{}
	for _, g := range view.Groups {
		groups[g.ID] = true
	}
	remaining := map[string]SSHServerView{}
	for _, s := range view.Servers {
		remaining[s.Target] = s
	}
	for _, s := range e.Servers {
		current, ok := remaining[s.Target]
		if !ok {
			return nil, errors.New("неизвестный или повторяющийся адрес SSH")
		}
		delete(remaining, s.Target)
		if s.Reviewers == nil || s.Groups == nil || cfg.Enabled && len(s.Reviewers)+len(s.Groups) == 0 {
			return nil, fmt.Errorf("%s — назначьте аудитора или группу AD для каждого записываемого сервера", s.Target)
		}
		s.Reviewers = slices.Clone(s.Reviewers)
		slices.Sort(s.Reviewers)
		for i, name := range s.Reviewers {
			id, ok := ids[name]
			if !ok || i > 0 && s.Reviewers[i-1] == name {
				return nil, fmt.Errorf("%s — выберите действующих аудиторов без повторений", s.Target)
			}
			if id != "" {
				cfg.LocalIDs[name] = id
			}
		}
		s.Groups = slices.Clone(s.Groups)
		slices.Sort(s.Groups)
		for i, id := range s.Groups {
			known := groups[id]
			if view.GroupsStale {
				// Offline edits may preserve or revoke an existing assignment,
				// never move one to a different host.
				known = slices.Contains(current.Groups, id)
			}
			if !validID(id) || !known || i > 0 && s.Groups[i-1] == id {
				return nil, fmt.Errorf("%s — проверьте синхронизацию AD и выберите группы без повторений", s.Target)
			}
		}
		if s.Mode == "" || s.Allow == nil || s.Deny == nil || s.Alert == nil {
			return nil, errors.New("для каждого узла нужны режим и три списка правил")
		}
		if s.NeedsReview() && !cfg.Enabled {
			return nil, errors.New("для согласования или обязательного наблюдения включите запись")
		}
		if len(s.Approval) > 0 && (!s.NeedsReview() || s.Mode != "controlled") {
			return nil, errors.New("для согласования операций включите строгий режим и выберите способ согласования подключения")
		}
		if !cfg.Enabled && (s.Mode != "interactive" || len(s.Alert) > 0) {
			return nil, errors.New("для строгого режима и оповещений включите запись")
		}
		if err := s.Catalog.Validate(); err != nil {
			return nil, fmt.Errorf("%s — %w", s.Target, err)
		}
		s.Catalog = s.Catalog.Complete(s.Allow)
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("%s — проверьте режим и списки команд. В строгом режиме нужна хотя бы одна допустимая операция. Имена не должны повторяться или содержать аргументы", s.Target)
		}
		if err := s.prepareCommandRules(cfg, ids, groups, view.GroupsStale, current.CommandRules); err != nil {
			return nil, fmt.Errorf("%s — %w", s.Target, err)
		}
		s.Allow = slices.Clone(s.Allow)
		s.Deny = slices.Clone(s.Deny)
		s.Alert = slices.Clone(s.Alert)
		s.Approval = append([]string{}, s.Approval...)
		slices.Sort(s.Approval)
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
	var supervised []*sshSession
	for _, s := range b.sshActive {
		if s.review != nil {
			supervised = append(supervised, s)
		}
	}
	b.mu.Unlock()
	b.sshNotices.notify()
	// Revoke reviewers before the next settings write, even if a subsequent
	// edit restores the exact same assignments between two monitor ticks.
	for _, s := range supervised {
		g := s.review
		g.mu.Lock()
		if g.claimed() {
			s.presentLocked(m)
		}
		g.mu.Unlock()
	}
	mode := "только подключения"
	if cfg.Enabled {
		mode = "полная запись"
	}
	users, groups := 0, 0
	for _, s := range cfg.Servers {
		users += len(s.Reviewers)
		groups += len(s.Groups)
	}
	msg := fmt.Sprintf("Сохранены настройки SSH · %s · серверов %d · назначений пользователей %d · назначений групп AD %d", mode, len(cfg.Servers), users, groups)
	if logChange("ok", msg+commandRuleChanges(current, cfg)) != nil {
		log.Printf("SSH · сбой записи подтверждения изменения %s", change.Connection)
	}
	out, _ := b.sshConfiguration()
	return out, nil
}

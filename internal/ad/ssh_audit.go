package ad

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshgate"
)

// A deployment can require full recording and restrict which administrators
// may edit policies. A catalog without this section starts in metadata mode.
type SSHAuditConfig struct {
	Reviewers []string `json:"reviewers"`
	Managers  []string `json:"managers,omitempty"`
	sshgate.Policy
}

func (p *Publisher) validateSSHAudit() error {
	cfg := p.SSHAudit
	if cfg != nil {
		if len(cfg.Reviewers) == 0 {
			return errors.New("укажите администраторов для просмотра записей в ssh_audit.reviewers")
		}
		for _, name := range slices.Concat(cfg.Reviewers, cfg.Managers) {
			if name == "" || !clean(name, 256) {
				return errors.New("недопустимый аудитор SSH")
			}
		}
		if err := cfg.Policy.Validate(); err != nil {
			return fmt.Errorf("ssh_audit: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, d := range p.Destinations {
		if d.SSHPolicy != nil {
			if d.Protocol != "ssh" || cfg == nil || d.SSHPolicy.Mode == "" {
				return errors.New("ssh_policy требует цель SSH, явный mode и включённый ssh_audit")
			}
			if err := d.SSHPolicy.Validate(); err != nil {
				return fmt.Errorf("ssh_policy: %w", err)
			}
		}
		if d.Protocol == "ssh" {
			k := strings.ToLower(d.Target)
			if seen[k] {
				return errors.New("повторяющийся адрес цели SSH")
			}
			seen[k] = true
		}
	}
	return nil
}

func (p *Publisher) sshPolicy(d destination) sshgate.Policy {
	if d.SSHPolicy != nil {
		return *d.SSHPolicy
	}
	if p.SSHAudit != nil {
		return p.SSHAudit.Policy
	}
	return sshgate.Policy{}
}

// Matching an administrator's name only grants contents when explicitly
// configured. Group membership never gives administrative privileges.
type sshReviewRights map[string]bool

func (m *Manager) sshRights(v Visitor, admin bool) sshReviewRights {
	rights := sshReviewRights{}
	if m == nil || m.cat.Publisher == nil || v.Principal == "" {
		return rights
	}
	pub := m.cat.Publisher
	cfg := m.sshSettings.Load()
	if cfg == nil {
		if admin && pub.SSHAudit != nil && slices.Contains(pub.SSHAudit.Reviewers, v.Principal) {
			for _, d := range pub.Destinations {
				if d.Protocol == "ssh" {
					rights[dbaudit.SSHScopeID(d.Target)] = true
				}
			}
		}
		return rights
	}
	named := admin && !strings.HasPrefix(v.Principal, "local:")
	var groups map[string]bool
	if v.Local {
		named = cfg.LocalIDs[v.Principal] == v.ObjectID && m.boundReviewer(v.Principal, v.ObjectID)
		if !named {
			return rights
		}
	} else {
		groups = m.sshAuditGroups(v)
		if !named && len(groups) == 0 {
			return rights
		}
	}
	known := map[string]bool{}
	for _, d := range pub.Destinations {
		if d.Protocol == "ssh" {
			known[d.Target] = true
		}
	}
	for _, s := range cfg.Servers {
		if !known[s.Target] {
			continue
		}
		if named && slices.Contains(s.Reviewers, v.Principal) || slices.ContainsFunc(s.Groups, func(id string) bool { return groups[id] }) {
			rights[dbaudit.SSHScopeID(s.Target)] = true
		}
	}
	return rights
}

// The portal only needs to know whether the visitor can open the section.
// Recompute the narrower set independently for each page and tail read.
func (m *Manager) SSHObserver(v Visitor) bool {
	return len(m.sshRights(v, false)) > 0
}

func (rights sshReviewRights) version() string {
	keys := make([]string, 0, len(rights))
	for key := range rights {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return cardID("ssh-review/" + strings.Join(keys, "/"))
}

var ErrSSHAudit = errors.New("запись сеанса SSH недоступна")

// Each recording gets a new public identifier independent of the admission.
// Never retain a credential, signer or browser token in the recording.
type sshRecording struct {
	mu                           sync.Mutex
	store                        *dbaudit.Store
	base                         dbaudit.Event
	start                        time.Time
	full, ended, stopped, failed bool
	unfinished                   json.RawMessage // a permitted controlled operation without a recorded outcome
}

func (b *Broker) sshTarget(s *sshSession, p publication, d destination, cols, rows int) (sshgate.Target, error) {
	m := b.Directory
	m.mu.RLock()
	binding := m.sshBindingLocked(d, s.visitor)
	m.mu.RUnlock()
	if d.Target != s.target || p.Instance != s.instance || binding.version != s.version || s.ctx.Err() != nil {
		return sshgate.Target{}, ErrHidden
	}
	policy := binding.policy
	client := "web"
	if s.menu {
		client = "ssh"
	} else if s.listener != nil {
		client = "native"
	}
	src, _, _ := net.SplitHostPort(s.remote)
	if ip := net.ParseIP(src); ip != nil {
		src = ip.String()
	} else {
		src = ""
	}
	s.rec = &sshRecording{store: m.sshAudit, full: binding.recording, start: time.Now(),
		base: dbaudit.Event{Session: auditID(), Connection: s.id, User: s.visitor.Principal,
			Database: p.Name, Role: p.User, Protocol: "ssh", Client: client, Source: src,
			Policy: policy.Mode + "-" + binding.version[:12]}}
	open := dbaudit.Event{Kind: "open", Status: "connecting", SSHScope: dbaudit.SSHScopeID(d.Target)}
	if s.rec.full {
		open.Data, _ = json.Marshal(map[string]any{"cols": cols, "rows": rows, "mode": policy.Mode, "target": p.Target, "auth": p.Auth})
	}
	if err := s.recordSSH(open); err != nil {
		return sshgate.Target{}, err
	}
	if policy.NeedsReview() {
		if !s.rec.full {
			return sshgate.Target{}, ErrSSHAudit
		}
		s.review = &sshReview{chat: policy.ChatApproval, notices: &b.sshNotices, ready: make(chan struct{}), until: s.rec.start.Add(observerWait)}
		waiting := "Ожидание независимого аудитора"
		if policy.ChatApproval {
			waiting = "Ожидание согласования в Telegram или Mattermost"
		}
		if err := s.observeEvent("waiting", waiting, false); err != nil {
			return sshgate.Target{}, err
		}
	}
	b.mu.Lock()
	// Opening the journal is deliberately outside b.mu. A changed policy
	// during that I/O must prevent the credential or agent reaching the host.
	if _, ok := s.current(m); b.closed || s.ctx.Err() != nil || !ok {
		b.mu.Unlock()
		return sshgate.Target{}, ErrHidden
	}
	if b.sshActive == nil {
		b.sshActive = make(map[string]*sshSession)
	}
	b.sshActive[s.rec.base.Session] = s
	if s.review != nil {
		b.sshWG.Go(func() { s.monitorReviewer(m) })
	}
	b.mu.Unlock()
	t := sshgate.Target{Address: p.Target, User: p.User, Auth: p.Auth, Fingerprint: d.HostKey, Policy: &policy}
	if s.rec.full {
		t.Audit = func(e sshgate.Event) error { return s.sshEvent(m, e) }
	}
	if s.review != nil {
		b.sshNotices.notify()
		if err := s.waitReviewer(m); err != nil {
			return sshgate.Target{}, err
		}
		if err := s.checkSSHCommand(m); err != nil {
			return sshgate.Target{}, err
		}
		t.Observer = func() error { return s.observerCurrent(m) }
		t.Approve = func(cmd string, closed <-chan struct{}) (bool, error) { return s.approveSSH(m, cmd, closed) }
	}
	if policy.Mode == "controlled" {
		t.BeforeCommand = func() error { return s.checkSSHCommand(m) }
	}
	return t, nil
}

func (s *sshSession) recordSSH(e dbaudit.Event) error {
	r := s.rec
	r.mu.Lock()
	defer r.mu.Unlock()
	terminal := e.Kind == "close" || e.Kind == "observe" && e.Status == "left" || e.Kind == "approval" && e.Status == "cancelled"
	if r.ended || r.failed || (r.stopped || s.ctx.Err() != nil) && !terminal {
		return ErrHidden
	}
	switch e.Kind {
	case "stop":
		r.stopped = true
		s.cancel()
	case "command":
		if s.review != nil && e.Status == "allowed" {
			r.unfinished = e.Data
		}
	case "exit":
		if r.unfinished != nil {
			var exit struct{ Command string }
			if json.Unmarshal(e.Data, &exit) == nil && exit.Command != "" {
				r.unfinished = nil
			}
		}
	case "close":
		r.ended = true
		e.MS = time.Since(r.start).Milliseconds()
		if r.stopped {
			e.Status = "stopped"
			e.Message = "Остановлен администратором"
		}
		if r.unfinished != nil {
			e.Data, e.Alert, e.Rule = r.unfinished, true, "outcome-unknown"
			e.Message += ". Исход последней операции неизвестен. Проверьте результат на сервере."
		}
	}
	e.Session, e.Connection, e.User = r.base.Session, r.base.Connection, r.base.User
	e.Database, e.Role, e.Protocol, e.Client = r.base.Database, r.base.Role, r.base.Protocol, r.base.Client
	e.Source, e.Policy = r.base.Source, r.base.Policy
	if r.store == nil || r.store.Append(e) != nil {
		r.failed = true
		s.cancel()
		log.Printf("SSH · сбой обязательной записи, сеанс %s", e.Session)
		return ErrSSHAudit
	}
	if e.Kind != "close" && e.Kind != "stop" && s.ctx.Err() != nil {
		return ErrHidden
	}
	return nil
}

// Check the latest grant even between watcher ticks. The gateway repeats
// this check after any blocking journal or terminal I/O, just before dispatch.
func (s *sshSession) checkSSHCommand(m *Manager) error {
	if _, ok := s.current(m); !ok || s.ctx.Err() != nil {
		s.cancel()
		return ErrHidden
	}
	return nil
}

func (s *sshSession) sshEvent(m *Manager, a sshgate.Event) error {
	if s.review != nil {
		if err := s.observerCurrent(m); err != nil {
			return err
		}
	}
	e := dbaudit.Event{Kind: a.Kind, Rule: a.Rule, Status: a.Status}
	if a.Kind == "command" || a.Kind == "denied" {
		m.mu.RLock()
		_, valid := s.currentLocked(m)
		if valid && a.Status != "guessed" {
			e.SSHFacts = m.sshFactsLocked(s.visitor)
		}
		m.mu.RUnlock()
		if a.Kind == "command" && (!valid || s.ctx.Err() != nil) {
			s.cancel()
			return ErrHidden
		}
	}
	if e.Status == "" {
		e.Status = "ok"
	}
	var data any
	switch a.Kind {
	case "output":
		data = map[string]any{"bytes": a.Bytes}
	case "resize":
		data = map[string]int{"cols": a.Cols, "rows": a.Rows}
	case "input":
		data = map[string]int{"size": a.Code}
	case "command", "denied":
		data = map[string]string{"command": a.Command}
		e.Alert = a.Kind == "denied" || a.Rule != ""
		if a.Kind == "denied" {
			e.Message = "Операция запрещена"
		} else if e.Alert {
			e.Message = "Сработало правило наблюдения"
		}
	case "exit":
		data = map[string]any{"code": a.Code, "command": a.Command}
		e.Message = fmt.Sprintf("Код завершения %d", a.Code)
	default:
		s.cancel()
		return ErrSSHAudit
	}
	var err error
	e.Data, err = json.Marshal(data)
	if err != nil {
		s.cancel()
		return ErrSSHAudit
	}
	return s.recordSSH(e)
}

func (s *sshSession) loginSSH(shell *sshgate.Shell, err error) (*sshgate.Shell, error) {
	e := dbaudit.Event{Kind: "login", Status: "ok"}
	if err != nil {
		e.Status, e.Message = "error", "Подключение к цели не установлено"
		if errors.Is(err, sshgate.ErrHostKey) {
			e.Alert, e.Rule, e.Message = true, "host-key", "Ключ сервера SSH не совпадает с доверенным"
		}
	}
	if auditErr := s.recordSSH(e); auditErr != nil {
		if shell != nil {
			shell.Close()
		}
		return nil, auditErr
	}
	return shell, err
}

func (b *Broker) finishSSH(s *sshSession, err error) {
	if s.rec == nil {
		return
	}
	s.closeReview()
	e := dbaudit.Event{Kind: "close", Status: "ok", Message: "Сеанс завершён"}
	if s.ctx.Err() != nil {
		e.Status, e.Message = "interrupted", "Соединение прервано или доступ отозван"
	} else if err != nil {
		e.Status, e.Message = "error", "Ошибка соединения"
	}
	_ = s.recordSSH(e)
	b.mu.Lock()
	delete(b.sshActive, s.rec.base.Session)
	b.mu.Unlock()
}

type SSHAuditSummary struct {
	ChatRequests map[string]string `json:"chatRequests,omitempty"`
	Reviews      map[string]string `json:"reviews"`
	Access       string            `json:"access"`
	Content      map[string]bool   `json:"content"`
	Manage       bool              `json:"manage"`
	CanStop      bool              `json:"canStop"`
	Next         string            `json:"next,omitempty"`
	Sessions     []dbaudit.Event   `json:"sessions"`
	Alerts       []dbaudit.Event   `json:"alerts"`
	Active       []string          `json:"active"`
	Full         bool              `json:"full"`
}

func (b *Broker) SSHAuditPage(v Visitor, admin bool, before string) (SSHAuditSummary, error) {
	m := b.Directory
	out := SSHAuditSummary{Reviews: map[string]string{}, Active: []string{}, Alerts: []dbaudit.Event{}, Content: map[string]bool{}}
	if m == nil || m.sshAudit == nil || v.Principal == "" {
		return out, ErrHidden
	}
	rights := m.sshRights(v, admin)
	if !admin && len(rights) == 0 {
		return out, ErrHidden
	}
	out.Full = len(rights) > 0
	out.Access = rights.version()
	out.CanStop = admin
	out.Manage = admin && m.CanManageSSH(v.Principal)
	allowed := func(scope string) bool { return admin || rights[scope] }
	// The separate administrator logs can reference many different
	// servers in a single stream. They never have a terminal scope.
	mark := func(e *dbaudit.Event) {
		if rights[e.SSHScope] {
			out.Content[e.Session] = true
		}
		e.SSHScope = ""
	}
	var err error
	out.Sessions, out.Next, err = m.sshAudit.SessionPageFor(before, allowed)
	if err != nil {
		return SSHAuditSummary{}, err
	}
	for i := range out.Sessions {
		mark(&out.Sessions[i])
	}
	if before == "" {
		var alerts []dbaudit.Event
		if admin {
			alerts, err = m.sshAudit.List(true)
		} else {
			alerts, err = m.sshAudit.SSHAlertsFor(rights)
		}
		if err != nil {
			return SSHAuditSummary{}, err
		}
		for _, e := range alerts {
			if allowed(e.SSHScope) {
				mark(&e)
				out.Alerts = append(out.Alerts, e)
			}
		}
		reviews := map[string]*sshSession{}
		b.mu.Lock()
		for id, s := range b.sshActive {
			if s.ctx.Err() != nil {
				continue
			}
			scope := dbaudit.SSHScopeID(s.target)
			if !allowed(scope) {
				continue
			}
			out.Active = append(out.Active, id)
			if rights[scope] && s.review != nil {
				reviews[id] = s
			}
			// A quiet terminal must stay discoverable even when the head
			// has rolled past its last frame.
			if !slices.ContainsFunc(out.Sessions, func(e dbaudit.Event) bool { return e.Session == id }) {
				e := s.rec.base
				e.Kind, e.Status, e.At, e.SSHScope = "open", "active", s.rec.start.UTC(), scope
				mark(&e)
				out.Sessions = append(out.Sessions, e)
			}
		}
		b.mu.Unlock()
		for id, s := range reviews {
			out.Reviews[id] = s.reviewState(v)
			if g := s.review; g.chat {
				g.mu.Lock()
				if g.lead(v) && !g.ended && g.pending != nil && time.Now().Before(g.pending.Expires) {
					if out.ChatRequests == nil {
						out.ChatRequests = map[string]string{}
					}
					out.ChatRequests[id] = "Команда · " + g.pending.Command + " · Ответьте в личном чате до " + g.pending.Expires.UTC().Format("15:04:05 UTC")
				}
				g.mu.Unlock()
			}
		}
	}
	if m.sshRights(v, admin).version() != out.Access {
		return SSHAuditSummary{}, ErrHidden
	}
	return out, nil
}

func (b *Broker) SSHAuditEvents(v Visitor, admin bool, id string, after int64) ([]dbaudit.Event, bool, error) {
	m := b.Directory
	if m == nil || m.sshAudit == nil || v.Principal == "" || after < 0 || len(id) != 32 || strings.ToLower(id) != id {
		return nil, false, ErrHidden
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil, false, ErrHidden
	}
	scope := m.sshAudit.SSHScope(id)
	full := m.sshRights(v, admin)[scope]
	if !admin && !full {
		return nil, false, ErrHidden
	}
	events, more, err := m.sshAudit.ReadPage(id, after)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, ErrHidden
	}
	if err != nil {
		return nil, false, err
	}
	for i := range events {
		events[i].SSHScope = ""
		if !full {
			events[i].Data = nil
		}
	}
	// Record every nonempty inspection, including live tail reads. The
	// inspection stream cannot recursively trigger another inspection.
	if len(events) > 0 && events[0].Kind != "read" {
		inspection := cardID("ssh-reads/" + time.Now().UTC().Format("2006-01-02") + "/" + v.Principal)
		err = m.sshAudit.Append(dbaudit.Event{Session: inspection, User: v.Principal, Client: "web", Protocol: "ssh",
			Kind: "read", Status: "ok", Connection: id, Message: "Просмотр сеанса " + id})
		if err != nil {
			return nil, false, ErrSSHAudit
		}
	}
	if full && !m.sshRights(v, admin)[scope] {
		return nil, false, ErrHidden
	}
	return events, more, nil
}

func (b *Broker) StopSSH(admin, id string) error {
	b.mu.Lock()
	s := b.sshActive[id]
	b.mu.Unlock()
	if admin == "" || s == nil || s.ctx.Err() != nil {
		return ErrHidden
	}
	return s.recordSSH(dbaudit.Event{Kind: "stop", Status: "ok", Message: "Завершил администратор " + admin})
}

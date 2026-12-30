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

func (m *Manager) sshReviewer(admin string) bool {
	if cfg := m.sshSettings.Load(); cfg != nil {
		if !slices.Contains(cfg.Reviewers, admin) {
			return false
		}
		if strings.HasPrefix(admin, "local:") {
			return m.boundReviewer(admin, cfg.LocalIDs[admin])
		}
		return true
	}
	c := m.cat.Publisher.SSHAudit
	return c != nil && slices.Contains(c.Reviewers, admin)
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
}

func (b *Broker) sshTarget(s *sshSession, p publication, d destination, cols, rows int) (sshgate.Target, error) {
	m := b.Directory
	binding := m.sshBinding(d)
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
	open := dbaudit.Event{Kind: "open", Status: "connecting"}
	if s.rec.full {
		open.Data, _ = json.Marshal(map[string]any{"cols": cols, "rows": rows, "mode": policy.Mode, "target": p.Target, "auth": p.Auth})
	}
	if err := s.recordSSH(open); err != nil {
		return sshgate.Target{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// Opening the journal is deliberately outside b.mu. A changed policy
	// during that I/O must prevent the credential or agent reaching the host.
	if b.closed || s.ctx.Err() != nil || !s.policyCurrent(m) {
		return sshgate.Target{}, ErrHidden
	}
	if b.sshActive == nil {
		b.sshActive = make(map[string]*sshSession)
	}
	b.sshActive[s.rec.base.Session] = s
	t := sshgate.Target{Address: p.Target, User: p.User, Auth: p.Auth, Fingerprint: d.HostKey, Policy: &policy}
	if s.rec.full {
		t.Audit = s.sshEvent
	}
	return t, nil
}

func (s *sshSession) recordSSH(e dbaudit.Event) error {
	r := s.rec
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended || r.failed || (r.stopped || s.ctx.Err() != nil) && e.Kind != "close" {
		return ErrHidden
	}
	switch e.Kind {
	case "stop":
		r.stopped = true
		s.cancel()
	case "close":
		r.ended = true
		e.MS = time.Since(r.start).Milliseconds()
		if r.stopped {
			e.Status = "stopped"
			e.Message = "Остановлен администратором"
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

func (s *sshSession) sshEvent(a sshgate.Event) error {
	e := dbaudit.Event{Kind: a.Kind, Rule: a.Rule, Status: a.Status}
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
	Manage   bool            `json:"manage"`
	CanStop  bool            `json:"canStop"`
	Next     string          `json:"next,omitempty"`
	Sessions []dbaudit.Event `json:"sessions"`
	Alerts   []dbaudit.Event `json:"alerts"`
	Active   []string        `json:"active"`
	Full     bool            `json:"full"`
}

func (b *Broker) SSHAuditSummary(admin string) (SSHAuditSummary, error) {
	return b.SSHAuditPage(admin, "")
}

func (b *Broker) SSHAuditPage(admin, before string) (SSHAuditSummary, error) {
	m := b.Directory
	out := SSHAuditSummary{Active: []string{}}
	if m == nil || m.sshAudit == nil || admin == "" {
		return out, ErrHidden
	}
	out.Full = m.sshReviewer(admin)
	var err error
	if out.Sessions, out.Next, err = m.sshAudit.SessionPage(before); err != nil || before != "" {
		return out, err
	}
	if out.Alerts, err = m.sshAudit.List(true); err != nil {
		return out, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, s := range b.sshActive {
		if s.ctx.Err() == nil {
			out.Active = append(out.Active, id)
			// A quiet terminal must stay discoverable even when the list
			// of recent sessions has already rolled past its last frame.
			if !slices.ContainsFunc(out.Sessions, func(e dbaudit.Event) bool { return e.Session == id }) {
				e := s.rec.base
				e.Kind, e.Status, e.At = "open", "active", s.rec.start.UTC()
				out.Sessions = append(out.Sessions, e)
			}
		}
	}
	return out, nil
}

func (b *Broker) SSHAuditEvents(admin, id string, after int64) ([]dbaudit.Event, bool, error) {
	m := b.Directory
	if m == nil || m.sshAudit == nil || admin == "" || after < 0 {
		return nil, false, ErrHidden
	}
	if len(id) != 32 || strings.ToLower(id) != id {
		return nil, false, ErrHidden
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil, false, ErrHidden
	}
	events, more, err := m.sshAudit.ReadPage(id, after)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, ErrHidden
	}
	if err != nil {
		return nil, false, err
	}
	if !m.sshReviewer(admin) {
		for i := range events {
			events[i].Data = nil
		}
	}
	// Record every nonempty inspection, including live tail reads. The
	// inspection stream cannot recursively trigger another inspection.
	if len(events) > 0 && events[0].Kind != "read" {
		inspection := cardID("ssh-reads/" + time.Now().UTC().Format("2006-01-02") + "/" + admin)
		err = m.sshAudit.Append(dbaudit.Event{Session: inspection, User: admin, Client: "web", Protocol: "ssh",
			Kind: "read", Status: "ok", Connection: id, Message: "Просмотр сеанса " + id})
		if err != nil {
			return nil, false, ErrSSHAudit
		}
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

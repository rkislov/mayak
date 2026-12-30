package ad

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
)

// Full capture is explicitly enabled by the deployment, never by a web request.
// Only named administrators may see the extra data carried in Event.Data.
type AuditConfig struct {
	Full      bool           `json:"full,omitempty"`
	Reviewers []string       `json:"reviewers,omitempty"`
	Deny      []DenyRule     `json:"deny,omitempty"`
	Syslog    dbaudit.Config `json:"syslog,omitempty"`
}
type DenyRule struct {
	Name      string `json:"name"`
	Protocol  string `json:"protocol,omitempty"`
	Database  string `json:"database,omitempty"`
	Operation string `json:"operation"`
	Object    string `json:"object,omitempty"`
	User      string `json:"user,omitempty"`
	Role      string `json:"role,omitempty"`
}

var ruleName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,60}$`)

func (m *Manager) openAudit() error {
	p := m.cat.Publisher
	if p == nil {
		return nil
	}
	cfg := p.Audit
	if cfg.Full && len(cfg.Reviewers) == 0 {
		return errors.New("для полной записи БД укажите администраторов в audit.reviewers")
	}
	for _, name := range cfg.Reviewers {
		if !clean(name, 256) || name == "" {
			return errors.New("недопустимый аудитор БД")
		}
	}
	if err := validateSQLRules(cfg.Deny); err != nil {
		return err
	}
	if err := m.openVideo(); err != nil {
		return err
	}
	return m.openJournals(cfg, p)
}

func validateSQLRules(rules []DenyRule) error {
	names := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		r.Operation = strings.ToUpper(r.Operation)
		r.Object = strings.ToLower(r.Object)
		schema, table, qualified := strings.Cut(r.Object, ".")
		if !ruleName.MatchString(r.Name) || names[r.Name] || r.Protocol != "" && !isDB(r.Protocol) ||
			r.Database != "" && !dbName.MatchString(r.Database) || r.Role != "" && !dbName.MatchString(r.Role) || !clean(r.User, 256) ||
			!slices.Contains([]string{"SELECT", "SHOW", "INSERT", "UPDATE", "DELETE"}, r.Operation) ||
			r.Object != "" && (!dbName.MatchString(schema) || qualified && (!dbName.MatchString(table) || r.Protocol != "postgres")) {
			return errors.New("проверьте имя и область запрета SQL в audit.deny")
		}
		names[r.Name] = true
	}
	return nil
}

func (m *Manager) openJournals(cfg AuditConfig, p *Publisher) error {
	var err error
	m.audit, err = dbaudit.Open(m.cat.StateDir, m.box, cfg.Syslog)
	if err != nil {
		return err
	}
	if p.SSHAudit != nil || m.sshSettings.Load() != nil || slices.ContainsFunc(p.Destinations, func(d destination) bool { return d.Protocol == "ssh" }) {
		m.sshAudit, err = dbaudit.OpenSSH(m.cat.StateDir, m.box, cfg.Syslog)
		if err != nil {
			m.audit.Close()
		}
	}
	return err
}
func (r DenyRule) matches(e dbaudit.Event, op, obj string) bool {
	if r.Operation != op || r.Protocol != "" && r.Protocol != e.Protocol || r.Database != "" && r.Database != e.Database ||
		r.User != "" && r.User != e.User || r.Role != "" && r.Role != e.Role {
		return false
	}
	if r.Object == "" {
		return true
	}
	if strings.Contains(r.Object, ".") {
		// For unqualified references, conservatively protect every name that can
		// resolve to this object via the server's search_path.
		return obj == r.Object || !strings.Contains(obj, ".") && strings.HasSuffix(r.Object, "."+obj)
	}
	return obj == r.Object || strings.HasSuffix(obj, "."+r.Object)
}
func sqlDeny(rules []DenyRule, context dbaudit.Event, action dbgate.SQLAction) string {
	for _, rule := range rules {
		if rule.matches(context, action.Operation, action.Object) {
			return rule.Name
		}
	}
	return ""
}

func auditID() string {
	var raw [16]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

var ErrDBAudit = errors.New("хранилище аудита БД недоступно")

func (s *dbSession) record(e dbaudit.Event) error {
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	if s.ended {
		return ErrHidden
	}
	if e.Kind == "close" {
		s.ended = true
	}
	e.Policy = s.event.Policy
	e.Session, e.Connection, e.User = s.event.Session, s.id, s.visitor.Principal
	e.Protocol, e.Client, e.Role, e.Database = s.event.Protocol, s.client(), s.event.Role, s.event.Database
	if s.manager.audit == nil || s.manager.audit.Append(e) != nil {
		log.Printf("БД · сбой обязательной записи, сеанс %s", e.Session)
		s.cancel()
		return ErrDBAudit
	}
	return nil
}

func (s *dbSession) command(stage, sql string, args ...any) error {
	return s.commandOn(&s.dbChannel, stage, sql, args...)
}

func (s *dbSession) commandOn(ch *dbChannel, stage, sql string, args ...any) error {
	stage, refused := strings.CutPrefix(stage, "denied-")
	refused = refused || stage == "denied"
	action, masked, ok := dbgate.Analyze(s.event.Protocol, sql)
	cfg := s.manager.cat.Publisher.Audit
	e := dbaudit.Event{Channel: ch.number, Kind: stage, SQL: masked, Status: "ok", Tx: ch.inTx.Load()}
	if stage == "query" {
		e.Status = "running"
	}
	if refused || !ok && stage != "client" {
		e.Rule = "sql-policy"
	} else if stage != "client" {
		e.Rule = sqlDeny(cfg.Deny, s.event, action)
	}
	if stage != "client" {
		e.SQLFacts = s.sqlFacts(ch, stage, action, ok)
	}
	if cfg.Full && (ok && stage != "client" || s.client() == "dbeaver") {
		var err error
		e.Data, err = json.Marshal(map[string]any{"sql": sql, "params": args})
		if err != nil {
			s.cancel()
			return ErrDBAudit
		}
	}
	if e.Rule != "" {
		e.Kind, e.Status, e.Alert = "denied", "denied", true
		e.Message = "Запрос отклонён правилом " + e.Rule
	}
	if err := s.record(e); err != nil {
		return err
	}
	// For a pre-existing protocol refusal preserve its specific client error.
	if e.Alert && !refused {
		return errors.New(e.Message)
	}
	return nil
}
func (s *dbSession) replyOn(ch *dbChannel, start time.Time, r dbgate.Result, err error) error {
	e := dbaudit.Event{Channel: ch.number, Kind: "reply", Status: "ok", Message: r.Tag, Rows: len(r.Rows), Affected: r.Affected, Tx: r.Transaction, MS: time.Since(start).Milliseconds()}
	if err != nil {
		e.Status, e.Message = "error", "СУБД отклонила запрос или произошла ошибка"
		if dbgate.IsDenied(err) {
			e.Status, e.Alert, e.Rule, e.Message = "denied", true, "sql-policy", err.Error()
		}
		if errors.Is(err, dbgate.ErrClosed) || s.ctx.Err() != nil {
			e.Status, e.Alert, e.Message = "unknown", true, "Сеанс прерван. Проверьте результат"
		}
	}
	if s.manager.cat.Publisher.Audit.Full {
		var marshalErr error
		e.Data, marshalErr = json.Marshal(r)
		if marshalErr != nil {
			s.cancel()
			return ErrDBAudit
		}
	}
	return s.record(e)
}

type Action struct {
	Action string `json:"action"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	Index  int    `json:"index"`
}

func (b *Broker) DBAction(v Visitor, id, token string, done <-chan struct{}, a Action) error {
	s, err := b.webDB(v, id, token, done)
	if err != nil {
		return err
	}
	if _, ok := s.current(); !ok {
		return ErrHidden
	}
	if !slices.Contains([]string{"click", "select", "table", "execute", "page", "begin", "commit", "rollback", "cancel", "scroll", "edit"}, a.Action) ||
		a.X < 0 || a.X > 1000 || a.Y < 0 || a.Y > 1000 || a.Index < 0 || a.Index > 1000000 {
		return ErrHidden
	}
	data, _ := json.Marshal(a)
	return s.record(dbaudit.Event{Kind: "ui", Status: "ok", Data: data})
}

type DBAuditSummary struct {
	Sessions []dbaudit.Event `json:"sessions"`
	Alerts   []dbaudit.Event `json:"alerts"`
	Active   []string        `json:"active"`
	Full     bool            `json:"full"`
	Rules    []DenyRule      `json:"rules"`
}

func (b *Broker) AuditSummary(admin string) (DBAuditSummary, error) {
	out := DBAuditSummary{Sessions: []dbaudit.Event{}, Alerts: []dbaudit.Event{}, Active: []string{}, Rules: []DenyRule{}}
	m := b.Directory
	if m == nil || m.audit == nil {
		return out, nil
	}
	cfg := m.cat.Publisher.Audit
	out.Full = cfg.Full && slices.Contains(cfg.Reviewers, admin)
	out.Rules = append(out.Rules, cfg.Deny...)
	var err error
	if out.Sessions, err = m.audit.List(false); err != nil {
		return out, err
	}
	if out.Alerts, err = m.audit.List(true); err != nil {
		return out, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.db {
		if s.ctx.Err() == nil {
			out.Active = append(out.Active, s.event.Session)
		}
	}
	return out, nil
}
func (b *Broker) AuditEvents(admin, id string, after int64) ([]dbaudit.Event, error) {
	m := b.Directory
	if m == nil || m.audit == nil || admin == "" || after < 0 {
		return nil, ErrHidden
	}
	ev, err := m.audit.Read(id, after)
	if err != nil {
		return nil, err
	}
	full := slices.Contains(m.cat.Publisher.Audit.Reviewers, admin)
	for i := range ev {
		if !full && ev[i].Kind != "ui" {
			ev[i].Data = nil
		}
	}
	// Keep inspection records in their own stream, never modify the recording
	// being read or create new pages in a reader's pagination loop.
	if len(ev) != 0 && ev[0].Kind != "read" {
		// Journal every nonempty page, even a direct request with a nonzero
		// cursor. Group inspections by reviewer and UTC day, not one file per click.
		if err = m.inspectDB(admin, id, "Просмотр сеанса "); err != nil {
			return nil, err
		}
	}
	if ev == nil {
		ev = []dbaudit.Event{}
	}
	return ev, nil
}
func (b *Broker) StopDB(admin, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.db {
		if s.event.Session == id && admin != "" {
			err := s.record(dbaudit.Event{Kind: "stop", Status: "ok", Message: "Завершил администратор " + admin})
			s.cancel()
			return err
		}
	}
	return ErrHidden
}

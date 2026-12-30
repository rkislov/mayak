package ad

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
)

const (
	observerWait  = 2 * time.Minute
	observerLease = 4 * time.Second
	approvalWait  = time.Minute
)

var ErrSSHReview = errors.New("ожидание аудитора завершено")

// All fields except ready are protected by mu. Neither the broker lock
// nor a journal lock may be held while waiting for an auditor or decision.
type sshReview struct {
	chat         bool // Independent approval, without an observer lease or a browser login.
	notices      *sshNoticeSignal
	mu           sync.Mutex
	ready        chan struct{}
	reviewer     Visitor
	admin        bool
	done         <-chan struct{}
	token, proof string
	until        time.Time
	ended, live  bool
	cursor       int64
	pending      *sshApproval
}
type sshApproval struct {
	SSHApprovalView
	result chan bool
}
type SSHApprovalView struct {
	ID      string    `json:"id"`
	Command string    `json:"command"`
	Expires time.Time `json:"expires"`
}
type SSHReviewAction struct {
	Action  string `json:"action"`
	Token   string `json:"token,omitempty"`
	Code    string `json:"code,omitempty"`
	Proof   string `json:"proof,omitempty"`
	Request string `json:"request,omitempty"`
}
type SSHReviewResult struct {
	Token   string           `json:"token,omitempty"`
	Secret  string           `json:"secret,omitempty"`
	QR      string           `json:"qr,omitempty"`
	Pending *SSHApprovalView `json:"pending,omitempty"`
}

func (g *sshReview) claimed() bool { return g.done != nil || g.chat && g.live }
func (g *sshReview) lead(v Visitor) bool {
	return g.reviewer.Principal == v.Principal && g.reviewer.ObjectID != "" && g.reviewer.ObjectID == v.ObjectID && g.reviewer.Local == v.Local
}
func (s *sshSession) independent(v Visitor) bool {
	return v.Principal != "" && !strings.EqualFold(v.Principal, s.visitor.Principal) &&
		(v.ObjectID == "" || v.ObjectID != s.visitor.ObjectID)
}
func reviewExpired(done <-chan struct{}) bool {
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}
func (s *sshSession) canObserve(m *Manager, v Visitor, admin bool, done <-chan struct{}) bool {
	return !reviewExpired(done) && s.independent(v) && m.sshRights(v, admin)[dbaudit.SSHScopeID(s.target)]
}

// The metadata list never carries an operation, a code or an attachment token.
func (s *sshSession) reviewState(v Visitor) string {
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.ended:
		return ""
	case !s.independent(v):
		return "self"
	case g.chat && !g.live:
		return "chat-waiting"
	case g.chat && g.pending != nil:
		return "chat-pending"
	case g.chat:
		return "chat-approved"
	case g.done == nil:
		return "waiting"
	case g.pending != nil && g.reviewer == v:
		return "pending"
	default:
		return "observing"
	}
}
func (s *sshSession) observeEvent(status, message string, alert bool) error {
	return s.recordSSH(dbaudit.Event{Kind: "observe", Status: status, Message: message, Alert: alert})
}
func (s *sshSession) approvalEvent(a *sshApproval, status, message string) error {
	data, _ := json.Marshal(map[string]string{"command": a.Command, "request": a.ID, "auditor": s.review.reviewer.Principal})
	return s.recordSSH(dbaudit.Event{Kind: "approval", Status: status, Message: message, Data: data, Alert: status == "rejected" || status == "timeout"})
}
func (s *sshSession) waitReviewer(m *Manager) error {
	g := s.review
	timer := time.NewTimer(time.Until(s.rec.start.Add(observerWait)))
	defer timer.Stop()
	select {
	case <-g.ready:
		return s.observerCurrent(m)
	case <-s.ctx.Done():
		return ErrSSHReview
	case <-timer.C:
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.live && s.presentLocked(m) {
			return nil
		}
		s.loseLocked("timeout", "Аудитор не присоединился за две минуты")
		return ErrSSHReview
	}
}
func (s *sshSession) monitorReviewer(m *Manager) {
	g := s.review
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		g.mu.Lock()
		stop := g.ended || (g.claimed() && !s.presentLocked(m))
		g.mu.Unlock()
		if stop {
			return
		}
	}
}

// Caller holds review.mu. Mark terminal first. Log the reason and cancel
// even when the journal fails. No heartbeat can revive an expired lease.
func (s *sshSession) loseLocked(status, message string) {
	g := s.review
	if g.ended {
		return
	}
	g.ended = true
	g.notices.notify()
	_ = s.observeEvent(status, message, status != "left")
	s.cancel()
}
func (s *sshSession) presentLocked(m *Manager) bool {
	g := s.review
	if g.ended || s.ctx.Err() != nil || !g.claimed() {
		return false
	}
	if g.chat {
		if !s.independent(g.reviewer) || !m.offlineRights(g.reviewer, g.admin)[dbaudit.SSHScopeID(s.target)] {
			s.loseLocked("lost", "Отозвано право согласования · "+g.reviewer.Principal)
			return false
		}
		return true
	}
	if !time.Now().Before(g.until) || !s.canObserve(m, g.reviewer, g.admin, g.done) {
		s.loseLocked("lost", "Потеряно подтверждение присутствия или право наблюдения · "+g.reviewer.Principal)
		return false
	}
	return true
}
func (s *sshSession) observerCurrent(m *Manager) error {
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	if !s.presentLocked(m) {
		return ErrSSHReview
	}
	return nil
}

// Issue a single-use receipt only after an authorized read reached the
// live edge of the recording. A stale page or a timer alone cannot renew it.
func (b *Broker) SSHReviewProof(id, token string, done <-chan struct{}, after int64, events []dbaudit.Event, more bool) string {
	if token == "" {
		return ""
	}
	b.mu.Lock()
	s := b.sshActive[id]
	b.mu.Unlock()
	if s == nil || s.review == nil {
		return ""
	}
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.chat || g.done != done || g.token != token || !s.presentLocked(b.Directory) {
		return ""
	}
	if after != g.cursor {
		return ""
	}
	if len(events) > 0 {
		g.cursor = events[len(events)-1].Seq
	}
	g.proof = ""
	if more || g.cursor == 0 {
		return ""
	}
	g.proof = rand.Text()
	return g.proof
}

func (b *Broker) ReviewSSH(v Visitor, admin bool, done <-chan struct{}, id string, action SSHReviewAction) (SSHReviewResult, error) {
	var zero SSHReviewResult
	b.mu.Lock()
	s := b.sshActive[id]
	b.mu.Unlock()
	m := b.Directory
	if s == nil || s.review == nil || s.ctx.Err() != nil || !s.canObserve(m, v, admin, done) {
		return zero, ErrHidden
	}
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.chat {
		return zero, ErrHidden
	}
	if s.ctx.Err() != nil || g.ended || !time.Now().Before(g.until) {
		return zero, ErrConflict
	}
	if action.Action == "prepare" || action.Action == "join" {
		if g.done != nil {
			return zero, ErrConflict
		}
		prepare := action.Action == "prepare"
		out, err := m.factor(v, done, prepare, action.Code)
		if err != nil {
			if !errors.Is(err, ErrSSHThrottle) {
				_ = s.observeEvent("error", "Не удалось подтвердить второй фактор · "+v.Principal, true)
			}
			return zero, err
		}
		if !s.canObserve(m, v, admin, done) || !time.Now().Before(g.until) || s.ctx.Err() != nil {
			return zero, ErrHidden
		}
		if prepare {
			return out, nil
		}
		if _, ok := s.current(m); !ok {
			return zero, ErrHidden
		}
		if err := s.observeEvent("verified", "Подтверждён второй фактор · "+v.Principal, false); err != nil {
			return zero, err
		}
		g.done, g.reviewer, g.admin, g.token = done, v, admin, rand.Text()
		g.until = time.Now().Add(observerLease)
		g.notices.notify()
		return SSHReviewResult{Token: g.token}, nil
	}
	if g.done == nil || g.done != done || g.reviewer != v || g.token != action.Token || !s.presentLocked(m) {
		return zero, ErrHidden
	}
	switch action.Action {
	case "leave":
		s.loseLocked("left", "Аудитор завершил наблюдение · "+v.Principal)
	case "pulse":
		if g.proof == "" || action.Proof != g.proof {
			return zero, ErrConflict
		}
		g.proof = ""
		if !g.live {
			if _, ok := s.current(m); !ok {
				return zero, ErrHidden
			}
			if err := s.observeEvent("joined", "Начато обязательное наблюдение · "+v.Principal, false); err != nil {
				return zero, err
			}
			if !s.presentLocked(m) {
				return zero, ErrSSHReview
			}
			g.live = true
			close(g.ready)
		}
		g.until = time.Now().Add(observerLease)
		if a := g.pending; a != nil && time.Now().Before(a.Expires) {
			copy := a.SSHApprovalView
			return SSHReviewResult{Pending: &copy}, nil
		}
	case "approve", "reject":
		a := g.pending
		if a == nil || a.ID != action.Request || !time.Now().Before(a.Expires) {
			return zero, ErrConflict
		}
		if _, ok := s.current(m); !ok {
			return zero, ErrHidden
		}
		return zero, s.decideLocked(a, action.Action == "approve", "веб-портал")
	default:
		return zero, ErrConflict
	}
	return zero, nil
}

// Caller holds review.mu and has revalidated the reviewer and exact request.
func (s *sshSession) decideLocked(a *sshApproval, approved bool, via string) error {
	g := s.review
	status, message := "rejected", "Запуск отклонён"
	if approved {
		status, message = "approved", "Разрешён один запуск"
	}
	if err := s.approvalEvent(a, status, message+" · "+g.reviewer.Principal+" · "+via); err != nil {
		return err
	}
	g.pending = nil
	g.notices.notify()
	a.result <- approved
	return nil
}

func (s *sshSession) approveSSH(m *Manager, command string, closed <-chan struct{}) (bool, error) {
	g := s.review
	g.mu.Lock()
	if !s.presentLocked(m) || g.pending != nil {
		g.mu.Unlock()
		return false, ErrSSHReview
	}
	a := &sshApproval{SSHApprovalView: SSHApprovalView{ID: rand.Text(), Command: command, Expires: time.Now().Add(approvalWait)}, result: make(chan bool, 1)}
	if err := s.approvalEvent(a, "pending", "Запрошено согласование операции"); err != nil {
		g.mu.Unlock()
		return false, err
	}
	g.pending = a
	g.notices.notify()
	g.mu.Unlock()
	timer := time.NewTimer(time.Until(a.Expires))
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return false, ErrSSHReview
	case <-closed:
		return false, ErrSSHReview
	case allowed := <-a.result:
		if err := s.observerCurrent(m); err != nil {
			return false, err
		}
		return allowed, nil
	case <-timer.C:
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.pending != a {
			select {
			case allowed := <-a.result:
				return allowed, nil
			default:
				return false, ErrSSHReview
			}
		}
		g.pending = nil
		g.notices.notify()
		return false, s.approvalEvent(a, "timeout", "Время согласования истекло")
	}
}
func (s *sshSession) closeReview() {
	g := s.review
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending != nil {
		_ = s.approvalEvent(g.pending, "cancelled", "Согласование отменено при завершении сеанса")
		g.pending = nil
	}
	if !g.ended && g.done != nil {
		_ = s.observeEvent("left", "Наблюдение завершено · "+g.reviewer.Principal, false)
	}
	g.ended = true
	g.notices.notify()
}

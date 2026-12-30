package ad

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
)

// A notification is only a link to a live review. Neither the approval
// request ID nor the command, host address or attachment credentials belong here.
type SSHNotice struct {
	Chat    bool      `json:"chat,omitempty"`
	ID      string    `json:"id"`
	Session string    `json:"session"`
	Kind    string    `json:"kind"`
	User    string    `json:"user"`
	Server  string    `json:"server"`
	Expires time.Time `json:"expires"`
}

// Coalesce invalidations, never enqueue session data or wait on subscribers.
// Subscribe before reading a snapshot so a concurrent change cannot be lost.
type sshNoticeSignal struct {
	mu      sync.Mutex
	changed chan struct{}
}

func (b *Broker) SSHNoticeChanges() <-chan struct{} {
	n := &b.sshNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.changed == nil {
		n.changed = make(chan struct{})
	}
	return n.changed
}

func (n *sshNoticeSignal) notify() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.changed != nil {
		close(n.changed)
		n.changed = nil
	}
}

func (s *sshSession) notice(v Visitor, done <-chan struct{}, external bool) (SSHNotice, bool) {
	g := s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	var n SSHNotice
	now := time.Now()
	if g.ended || s.ctx.Err() != nil || (!(g.chat && g.live) && !now.Before(g.until)) || !s.independent(v) {
		return n, false
	}
	n.Chat = g.chat
	switch {
	case !g.claimed():
		n.Kind, n.Expires = "connection", g.until
		n.ID = cardID("ssh-wait/" + s.rec.base.Session)
	// Additional auditors receive an advisory message only. The live
	// inbox and the decision endpoint remain bound to the exact login.
	case g.live && (g.chat || !reviewExpired(g.done)) && (external || g.chat && g.lead(v) || g.reviewer == v && g.done == done) && g.pending != nil && now.Before(g.pending.Expires):
		n.Kind, n.Expires = "approval", g.pending.Expires
		n.ID = cardID("ssh-approval/" + g.pending.ID)
	default:
		return n, false
	}
	n.Session, n.User, n.Server = s.rec.base.Session, s.rec.base.User, s.rec.base.Database
	return n, true
}

// SSHNotices is a read-only projection of actionable requests. Subscribing
// cannot claim a review, renew an observer lease or disclose the archive.
func (b *Broker) SSHNotices(v Visitor, admin bool, done <-chan struct{}) ([]SSHNotice, error) {
	m := b.Directory
	if reviewExpired(done) {
		return nil, ErrHidden
	}
	rights := m.sshRights(v, admin)
	if len(rights) == 0 {
		return nil, ErrHidden
	}
	b.mu.Lock()
	var active []*sshSession
	for _, s := range b.sshActive {
		if s.review != nil && rights[dbaudit.SSHScopeID(s.target)] {
			active = append(active, s)
		}
	}
	b.mu.Unlock()
	result := []SSHNotice{}
	for _, s := range active {
		if n, ok := s.notice(v, done, false); ok {
			result = append(result, n)
		}
	}
	slices.SortFunc(result, func(a, b SSHNotice) int {
		if d := a.Expires.Compare(b.Expires); d != 0 {
			return d
		}
		return strings.Compare(a.ID, b.ID)
	})
	if reviewExpired(done) || len(result) > 0 && m.sshRights(v, admin).version() != rights.version() {
		return nil, ErrHidden
	}
	return result, nil
}

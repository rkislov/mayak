package ad

import (
	"context"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshnotify"
)

// External subscriptions are bound to an immutable account ID. They carry
// no login/session rights. Resolve both the identity and current assignments
// from the live stores before each attempt, even if nobody is signed in.
func (b *Broker) deliveryRights(v Visitor) sshReviewRights {
	return b.Directory.offlineRights(v, slices.Contains(b.DomainAdmins, v.Principal))
}

func (m *Manager) offlineRights(v Visitor, admin bool) sshReviewRights {
	if v.ObjectID == "" {
		return nil
	}
	if v.Local {
		if m.Local == nil {
			return nil
		}
		u, ok := m.Local.Current(v.ObjectID)
		if !ok || "local:"+u.Username != v.Principal {
			return nil
		}
		admin = u.Admin
	} else {
		if g, _ := m.auditMember(v); g == nil {
			return nil
		}
	}
	return m.sshRights(v, admin)
}

func (b *Broker) supervisedSessions() []*sshSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	var sessions []*sshSession
	for _, s := range b.sshActive {
		if s.review != nil && s.ctx.Err() == nil {
			sessions = append(sessions, s)
		}
	}
	return sessions
}

// The opaque fragment is a locator, not a credential. Never put SSH account
// names, addresses, commands or decision capabilities into an external link.
func (b *Broker) ResolveSSHNotice(v Visitor, admin bool, done <-chan struct{}, id string) (SSHNotice, error) {
	if len(id) == 32 && !reviewExpired(done) {
		for _, s := range b.supervisedSessions() {
			if n, ok := s.notice(v, nil, true); ok && n.ID == id && b.Directory.sshRights(v, admin)[dbaudit.SSHScopeID(s.target)] && !reviewExpired(done) {
				return n, nil
			}
		}
	}
	return SSHNotice{}, ErrHidden
}

func deliveryText(portal string, n SSHNotice) string {
	prompt := "Запрос на подключение по SSH. Нужен независимый аудитор."
	if n.Kind == "approval" {
		prompt = "Запрос на согласование операции SSH. Решение принимает только ведущий аудитор в текущем эфире."
		if n.Chat {
			prompt = "Запрос на согласование операции SSH. Решение принимает ведущий аудитор в мессенджере."
		}
	}
	return fmt.Sprintf("Маяк · %s\nСрок ответа до %s.\nОткройте портал для проверки актуальности запроса.\n%s/#ssh-request=%s", prompt, n.Expires.UTC().Format("02.01.2006 15:04:05 UTC"), strings.TrimSuffix(portal, "/"), n.ID)
}

type noticeJob struct {
	session *sshSession
	contact sshContact
	notice  SSHNotice
	epoch   uint64
}

func (b *Broker) watchTayga(ctx context.Context, job noticeJob, card *sshnotify.TaygaCard) {
	poll, cancel := context.WithDeadline(ctx, job.notice.Expires)
	defer cancel()
	active := func() bool {
		c := job.contact
		n, ok := job.session.notice(c.Owner, nil, true)
		if !ok || n.ID != job.notice.ID {
			return false
		}
		d := b.Directory.delivery
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.generation[c.Channel] == job.epoch && d.contact(contactKey(c.Owner, c.Channel)).Revision == c.Revision && d.unique(c)
	}
	card.Watch(poll, active, func(click sshnotify.Click) sshnotify.Reply {
		reply := b.ChatDecision(click)
		// Replies are independent posts, so distinguish simultaneous requests.
		reply.Text = "Маяк · № " + job.notice.ID[:8] + " · " + reply.Text
		return reply
	})
}

func (b *Broker) jobs() map[string]noticeJob {
	out := map[string]noticeJob{}
	sessions := b.supervisedSessions()
	if len(sessions) == 0 {
		return out
	}
	d := b.Directory.delivery
	d.mu.Lock()
	cfg := d.profile.Config
	contacts := maps.Clone(d.contacts)
	generation := maps.Clone(d.generation)
	d.mu.Unlock()
	for _, c := range contacts {
		if !enabled(cfg, c.Channel) || !applicable(c, cfg) {
			continue
		}
		rights := b.deliveryRights(c.Owner)
		for _, s := range sessions {
			if !rights[dbaudit.SSHScopeID(s.target)] {
				continue
			}
			if n, ok := s.notice(c.Owner, nil, true); ok {
				key := cardID(n.ID + "/" + c.Channel + "/" + c.Address)
				out[key] = noticeJob{s, c, n, generation[c.Channel]}
			}
		}
	}
	return out
}

func (b *Broker) deliver(ctx context.Context, job noticeJob) sshnotify.Result {
	d := b.Directory.delivery
	c, s := job.contact, job.session
	d.mu.Lock()
	current := d.contact(contactKey(c.Owner, c.Channel))
	cfg, sender := d.profile.Config, d.sender
	canVote := buttons(cfg, c.Channel) && job.notice.Chat && d.unique(c)
	epoch := d.generation[c.Channel]
	d.mu.Unlock()
	if epoch != job.epoch || !enabled(cfg, c.Channel) || current.Revision != c.Revision || !b.deliveryRights(c.Owner)[dbaudit.SSHScopeID(s.target)] {
		return sshnotify.Result{}
	}
	n, ok := s.notice(c.Owner, nil, true)
	if !ok || n.ID != job.notice.ID {
		return sshnotify.Result{}
	}
	if transport, ok := sender.(cardSender); ok && canVote {
		if card, ok := s.eventCard(c, n, cfg.PortalURL); ok {
			return d.sendCard(ctx, transport, c, n, card, epoch)
		}
	}
	return sender.Send(ctx, c.Channel, c.Address, deliveryText(cfg.PortalURL, n))
}

func (b *Broker) StartSSHDelivery(parent context.Context) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.Directory == nil || b.Directory.delivery == nil || b.stopDelivery != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	b.stopDelivery = cancel
	b.sshWG.Go(func() { b.dispatch(ctx) })
	b.sshWG.Go(func() { b.watchTelegram(ctx) })
}

// Only live requests are deliverable. A snapshot replaces any obsolete work,
// including pending retries. No disk spool can replay an old approval on boot.
func (b *Broker) dispatch(ctx context.Context) {
	type attempt struct {
		count    int
		retry    time.Time
		cancel   context.CancelFunc
		finished bool
	}
	type completion struct {
		key, channel string
		state        *attempt
		result       sshnotify.Result
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	running := map[string]int{}
	states := map[string]*attempt{}
	results := make(chan completion, 8)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var changes <-chan struct{}
	var jobs map[string]noticeJob
	for ctx.Err() == nil {
		// Completing a single delivery frees a worker. Reuse the snapshot
		// until the next invalidation, rechecking just that worker's target.
		if changes == nil {
			changes = b.SSHNoticeChanges()
			jobs = b.jobs()
			for key, state := range states {
				if _, ok := jobs[key]; !ok {
					if state.cancel != nil {
						state.cancel()
					}
					delete(states, key)
				}
			}
		}
		for key, job := range jobs {
			ch := job.contact.Channel
			if running[ch] >= 4 {
				continue
			}
			state := states[key]
			if state == nil {
				state = &attempt{}
				states[key] = state
			}
			if state.finished || state.cancel != nil || time.Now().Before(state.retry) {
				continue
			}
			request, cancel := context.WithDeadline(ctx, job.notice.Expires)
			state.cancel = cancel
			state.count++
			running[ch]++
			workers.Go(func() {
				r := b.deliver(request, job)
				select {
				case results <- completion{key, ch, state, r}:
				case <-ctx.Done():
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-changes:
			changes = nil
		case <-tick.C:
			b.Directory.delivery.pruneActions()
			changes = nil
		case done := <-results:
			running[done.channel]--
			state := done.state
			state.cancel()
			state.cancel = nil
			if states[done.key] != state {
				continue
			}
			delay := done.result.RetryAfter
			if delay > 0 && state.count < 3 {
				state.retry = time.Now().Add(max(delay, time.Duration(state.count)*time.Second))
				if state.retry.Before(jobs[done.key].notice.Expires) {
					continue
				}
			}
			state.finished = true
			if card := done.result.Tayga; card != nil {
				job := jobs[done.key]
				workers.Go(func() { b.watchTayga(ctx, job, card) })
			}
			status := "принято службой"
			if !done.result.Accepted {
				status = "доставка не подтверждена"
			}
			log.Printf("SSH · %s · %s · %s · попыток %d", jobs[done.key].notice.Kind, done.channel, status, state.count)
		}
	}
}

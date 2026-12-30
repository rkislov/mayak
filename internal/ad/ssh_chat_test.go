package ad

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
	"github.com/rkislov/mayak/internal/sshnotify"
)

type fakeCards struct{ card sshnotify.Card }

func (f *fakeCards) Send(_ context.Context, _, _, _ string) sshnotify.Result {
	return sshnotify.Result{Accepted: true}
}
func (f *fakeCards) SendCard(_ context.Context, _, _ string, card sshnotify.Card) sshnotify.Result {
	f.card = card
	return sshnotify.Result{Accepted: true, ChatID: "private", MessageID: "post"}
}

func TestSSHChatDecision(t *testing.T) {
	t.Run("reject admission", func(t *testing.T) { chatReview(t, false) })
	t.Run("approve and decide operations", func(t *testing.T) { chatReview(t, true) })
}
func chatReview(t *testing.T, admit bool) {
	b, user, _, edit := commandSessionFixture(t)
	m := b.Directory
	path := filepath.Join(t.TempDir(), "users")
	if err := localuser.Init(path, "auditor", rand.Text()); err != nil {
		t.Fatal(err)
	}
	var err error
	if m.Local, err = localuser.Open(path); err != nil {
		t.Fatal(err)
	}
	if err = m.Local.Edit(localuser.Edit{Revision: m.Local.List().Revision, Username: "backup", Password: rand.Text()}); err != nil {
		t.Fatal(err)
	}
	people := map[string]Visitor{}
	for _, u := range m.Local.List().Users {
		people[u.Username] = Visitor{Principal: "local:" + u.Username, Local: true, ObjectID: u.ID}
	}
	lead, backup := people["auditor"], people["backup"]
	policy := &edit.Servers[0]
	policy.ChatApproval = true
	policy.Approval = []string{"id"}
	policy.Reviewers = []string{lead.Principal, backup.Principal}
	policy.RequireObserver = true
	edit.Revision = sshSettingsViewForChat(t, b).Revision
	if _, err = b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err == nil {
		t.Fatal("mixed modes allowed")
	}
	policy.RequireObserver = false
	if _, err = b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	if !sshSettingsViewForChat(t, b).Servers[0].ChatApproval {
		t.Fatal("policy lost")
	}
	d := m.delivery
	sender := &fakeCards{}
	d.sender = sender
	d.profile.Config = sshnotify.Config{PortalURL: "https://portal.example", Telegram: &sshnotify.TelegramConfig{Buttons: true}, Mattermost: &sshnotify.MattermostConfig{URL: "https://chat.example", Buttons: true}}
	bind := func(v Visitor, ch, addr string) sshContact {
		c := sshContact{Channel: ch, Owner: v, Address: addr, Revision: rand.Text(), Instance: "https://chat.example"}
		d.contacts[contactKey(v, ch)] = c
		return c
	}
	tele := bind(lead, "telegram", "123")
	mm := bind(lead, "mattermost", "id:"+strings.Repeat("a", 26))
	other := bind(backup, "telegram", "456")
	self := bind(user, "telegram", "789")
	card := commandCard(t, m, user)
	if !card.ChatApproval || card.RequireObserver {
		t.Fatal("wrong client card")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &sshSession{visitor: user, id: card.ID, done: ctx.Done(), ctx: ctx, cancel: cancel}
	p, _, ok := s.bind(m)
	if !ok {
		t.Fatal("grant")
	}
	target := make(chan sshgate.Target, 1)
	go func() { dst, _ := b.sshTarget(s, p, s.destination, 80, 24); target <- dst }()
	id := waitForReview(t, func() string {
		b.mu.Lock()
		defer b.mu.Unlock()
		for k := range b.sshActive {
			return k
		}
		return ""
	})
	if _, err = b.ReviewSSH(lead, true, make(chan struct{}), id, SSHReviewAction{Action: "prepare"}); !errors.Is(err, ErrHidden) {
		t.Fatal("chat admitted a browser attachment")
	}
	deliver := func(c sshContact) sshnotify.Card {
		t.Helper()
		sender.card = sshnotify.Card{}
		for _, j := range b.jobs() {
			if j.contact.Revision == c.Revision {
				if !b.deliver(ctx, j).Accepted {
					t.Fatal("delivery failed")
				}
				return sender.card
			}
		}
		return sshnotify.Card{}
	}
	click := func(c sshContact, token string) sshnotify.Click {
		return sshnotify.Click{Channel: c.Channel, User: c.Address, ChatID: "private", MessageID: "post", Token: token}
	}
	if deliver(self).Yes != "" {
		t.Fatal("operator can vote")
	}
	a, v := deliver(tele), deliver(mm)
	if a.Yes == "" || v.Yes == "" || !strings.Contains(v.Text, user.Principal) {
		t.Fatal("missing card")
	}
	info := b.ChatDecision(click(mm, v.Details))
	if info.Decided || !strings.Contains(info.Text, v.Link) {
		t.Fatal("details accepted or wrong link")
	}
	bad := click(tele, a.Yes)
	bad.MessageID = "forwarded"
	for _, forged := range []sshnotify.Click{bad, click(other, a.Yes), click(mm, a.Yes)} {
		if b.ChatDecision(forged).Decided {
			t.Fatal("forged click")
		}
	}
	select {
	case <-target:
		t.Fatal("admitted before decision")
	default:
	}
	if !admit {
		if !b.ChatDecision(click(mm, v.No)).Decided || b.ChatDecision(click(tele, a.Yes)).Decided {
			t.Fatal("a denied connection was reopened")
		}
		select {
		case dst := <-target:
			if dst.Address != "" || ctx.Err() == nil {
				t.Fatal("a denied connection reached the target")
			}
		case <-time.After(time.Second):
			t.Fatal("denial did not stop admission")
		}
		return
	}
	results := make(chan sshnotify.Reply, 2)
	for _, x := range []sshnotify.Click{click(tele, a.Yes), click(mm, v.Yes)} {
		go func() { results <- b.ChatDecision(x) }()
	}
	if (<-results).Decided == (<-results).Decided {
		t.Fatal("race must select exactly one answer")
	}
	var dst sshgate.Target
	select {
	case dst = <-target:
	case <-time.After(time.Second):
		t.Fatal("blocked admission")
	}
	if dst.Observer == nil || dst.Approve == nil || dst.Observer() != nil || b.ChatDecision(click(mm, v.No)).Decided {
		t.Fatal("approval or replay")
	}
	ask := func() chan bool {
		out := make(chan bool, 1)
		go func() { yes, _ := dst.Approve("id -un", ctx.Done()); out <- yes }()
		waitForReview(t, func() string {
			if n, ok := s.notice(lead, nil, true); ok {
				return n.ID
			}
			return ""
		})
		return out
	}
	decision := ask()
	if deliver(other).Yes != "" {
		t.Fatal("secondary auditor can vote")
	}
	first := deliver(tele)
	if first.Yes == "" || !strings.Contains(first.Text, "id -un") {
		t.Fatal("command missing")
	}
	if !b.ChatDecision(click(tele, first.Yes)).Decided || !<-decision {
		t.Fatal("command not approved")
	}
	decision = ask()
	if b.ChatDecision(click(tele, first.Yes)).Decided {
		t.Fatal("replayed same command")
	}
	second := deliver(mm)
	if !b.ChatDecision(click(mm, second.No)).Decided || <-decision {
		t.Fatal("denial ignored")
	}
	ask()
	stale := deliver(tele)
	delete(d.contacts, contactKey(lead, "telegram"))
	if b.ChatDecision(click(tele, stale.Yes)).Decided {
		t.Fatal("removed contact")
	}
	expired := deliver(mm)
	d.actions[expired.Yes].notice.Expires = time.Now().Add(-time.Second)
	if b.ChatDecision(click(mm, expired.Yes)).Decided {
		t.Fatal("expired ticket")
	}
	valid := deliver(mm)
	view := sshSettingsViewForChat(t, b)
	edit.Revision = view.Revision
	policy.Reviewers = []string{backup.Principal}
	if _, err = b.SaveSSHConfiguration(ctx, settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	if b.ChatDecision(click(mm, valid.Yes)).Decided || ctx.Err() == nil {
		t.Fatal("revocation ignored")
	}
}

func sshSettingsViewForChat(t *testing.T, b *Broker) SSHSettingsView {
	t.Helper()
	v, err := b.SSHConfiguration(settingsManager)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

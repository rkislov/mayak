package ad

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshnotify"
)

type fakeDelivery func(context.Context, string, string, string) sshnotify.Result

func (f fakeDelivery) Send(ctx context.Context, ch, address, msg string) sshnotify.Result {
	return f(ctx, ch, address, msg)
}

func deliveryFixture(t *testing.T) (*Broker, Visitor, *sshSession) {
	t.Helper()
	b, v, _, edit := commandSessionFixture(t)
	m := b.Directory
	server := &edit.Servers[0]
	server.RequireObserver = true
	server.Approval = []string{"id"}
	server.Groups = []string{guid(2)}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	cfg := &sshnotify.Config{PortalURL: "https://portal.example", SMTP: &sshnotify.SMTPConfig{Address: "smtp.test:465", Mode: "tls", From: "notify@example.org"}}
	m.cat.Publisher.SSHNotifications = cfg
	if err := m.loadSSHDelivery(); err != nil {
		t.Fatal(err)
	}
	id := auditID()
	s := &sshSession{ctx: t.Context(), visitor: Visitor{Principal: "local:tester", Local: true}, target: server.Target,
		rec:    &sshRecording{base: dbaudit.Event{Session: id, User: "local:tester", Database: "private-name"}},
		review: &sshReview{notices: &b.sshNotices, until: time.Now().Add(time.Minute)}}
	b.sshActive = map[string]*sshSession{id: s}
	return b, v, s
}

func TestSSHDeliveryBoundContact(t *testing.T) {
	b, v, _ := deliveryFixture(t)
	m := b.Directory
	const address = "viewer@example.org"
	var code string
	m.delivery.sender = fakeDelivery(func(_ context.Context, ch, to, msg string) sshnotify.Result {
		if ch != "email" || to != address {
			t.Fatal("wrong verification route")
		}
		code = regexp.MustCompile("[0-9]{8}").FindString(msg)
		return sshnotify.Result{Accepted: true}
	})
	done := make(chan struct{})
	start := SSHContactEdit{Action: "start", Channel: "email", Address: address}
	edit := func(in SSHContactEdit, expected error) {
		t.Helper()
		if err := b.EditSSHContact(t.Context(), v, false, done, in); !errors.Is(err, expected) {
			t.Fatalf("unexpected %s error %v", in.Action, err)
		}
	}
	edit(start, nil)
	edit(start, ErrSSHThrottle)
	if code == "" || len(b.jobs()) != 0 {
		t.Fatal("unconfirmed contact used")
	}
	confirm := SSHContactEdit{Action: "confirm", Channel: "email", Code: code}
	if err := b.EditSSHContact(t.Context(), v, false, make(chan struct{}), confirm); !errors.Is(err, ErrConfirmation) {
		t.Fatal("borrowed challenge")
	}
	edit(SSHContactEdit{Action: "confirm", Channel: "email", Code: "bad"}, ErrConfirmation)
	edit(confirm, nil)
	edit(confirm, ErrConflict)
	view, err := b.SSHChannels(v, false, done)
	if err != nil || len(view.Channels) != 1 || view.Channels[0].Destination == address || view.Channels[0].Revision == "" {
		t.Fatal("invalid contact display", err)
	}
	file := filepath.Join(m.cat.StateDir, contactStore)
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte(address)) || bytes.Contains(raw, []byte(code)) {
		t.Fatal("unencrypted contact store", err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("contact permissions")
	}
	close(done)
	if err := m.loadSSHDelivery(); err != nil {
		t.Fatal(err)
	}
	if len(b.jobs()) != 1 {
		t.Fatal("missing offline subscription after restart")
	}
	done = make(chan struct{})
	edit(SSHContactEdit{Action: "remove", Channel: "email", Revision: "old"}, ErrConflict)
	edit(SSHContactEdit{Action: "remove", Channel: "email", Revision: view.Channels[0].Revision}, nil)
	if len(b.jobs()) != 0 {
		t.Fatal("removed destination still in queue")
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if m.loadSSHDelivery() == nil {
		t.Fatal("corrupt contacts accepted")
	}
}

func TestSSHDeliveryOfflineSecondaryAuditor(t *testing.T) {
	b, v, s := deliveryFixture(t)
	m := b.Directory
	c := sshContact{Owner: v, Channel: "email", Address: "viewer@example.org", Revision: "version"}
	m.delivery.contacts[contactKey(v, "email")] = c
	s.review.live = true
	s.review.done = make(chan struct{})
	s.review.reviewer = Visitor{Principal: "other@LAB.EXAMPLE"}
	s.review.pending = &sshApproval{SSHApprovalView: SSHApprovalView{ID: "private-id", Command: "id -un", Expires: time.Now().Add(time.Minute)}}
	login := make(chan struct{})
	if list, err := b.SSHNotices(v, false, login); err != nil || len(list) != 0 {
		t.Fatal("advisory message granted an actionable notice")
	}
	m.delivery.sender = fakeDelivery(func(_ context.Context, ch, to, body string) sshnotify.Result {
		for _, hidden := range []string{"private-id", "id -un", s.target, s.visitor.Principal, "private-name", s.rec.base.Session, v.Principal} {
			if strings.Contains(body, hidden) {
				t.Fatal("private details in external notice")
			}
		}
		if !strings.Contains(body, "ведущий аудитор") || !strings.Contains(body, "https://portal.example/#ssh-request=") {
			t.Fatal("missing advisory text or link")
		}
		return sshnotify.Result{Accepted: true}
	})
	var job noticeJob
	for _, j := range b.jobs() {
		job = j
	}
	if job.session == nil || !b.deliver(t.Context(), job).Accepted {
		t.Fatal("offline auditor skipped")
	}
	n, err := b.ResolveSSHNotice(v, false, login, job.notice.ID)
	if err != nil || n.Kind != "approval" || n.Session != s.rec.base.Session {
		t.Fatal("active link not resolved", err)
	}
	if _, err = b.ReviewSSH(v, false, login, n.Session, SSHReviewAction{Action: "approve", Request: "private-id"}); !errors.Is(err, ErrHidden) {
		t.Fatal("secondary auditor decided")
	}
	s.review.pending = nil
	if _, err := b.ResolveSSHNotice(v, false, login, n.ID); !errors.Is(err, ErrHidden) {
		t.Fatal("stale link")
	}
	if b.deliver(t.Context(), job).Accepted {
		t.Fatal("stale approval retried")
	}
	s.review.pending = &sshApproval{SSHApprovalView: SSHApprovalView{ID: "private-id", Expires: time.Now().Add(time.Minute)}}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err = m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.deliver(t.Context(), job).Accepted || len(b.jobs()) > 0 {
		t.Fatal("removed group retained delivery")
	}
}

func TestSSHDeliveryCancellation(t *testing.T) {
	b, v, s := deliveryFixture(t)
	d := b.Directory.delivery
	c := sshContact{Owner: v, Channel: "email", Address: "viewer@example.org", Revision: "version"}
	d.contacts[contactKey(v, "email")] = c
	started, stopped := make(chan struct{}), make(chan struct{})
	d.sender = fakeDelivery(func(ctx context.Context, _, _, _ string) sshnotify.Result {
		close(started)
		<-ctx.Done()
		close(stopped)
		return sshnotify.Result{}
	})
	b.StartSSHDelivery(t.Context())
	b.StartSSHDelivery(t.Context())
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no offline delivery")
	}
	s.review.mu.Lock()
	s.review.ended = true
	s.review.mu.Unlock()
	b.sshNotices.notify()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight delivery survived cancellation")
	}
}

package ad

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshgate"
)

func waitForReview(t *testing.T, check func() string) string {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		if id := check(); id != "" {
			return id
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing SSH review")
	return ""
}

func TestSSHReviewAdmissionAndDecisions(t *testing.T) {
	b, user, _, edit := commandSessionFixture(t)
	m := b.Directory
	server := &edit.Servers[0]
	server.RequireObserver = true
	server.Approval = []string{"id", "uptime"}
	server.Groups = []string{guid(2)}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	card := commandCard(t, m, user)
	if !card.RequireObserver {
		t.Fatal("missing notice")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &sshSession{visitor: user, id: card.ID, done: ctx.Done(), ctx: ctx, cancel: cancel}
	changes := b.SSHNoticeChanges()
	pub, _, ok := s.bind(m)
	if !ok {
		t.Fatal("no publication")
	}
	targets := make(chan sshgate.Target, 1)
	go func() {
		dst, err := b.sshTarget(s, pub, s.destination, 80, 24)
		if err != nil && ctx.Err() == nil {
			t.Error(err)
		}
		targets <- dst
	}()
	id := waitForReview(t, func() string {
		b.mu.Lock()
		defer b.mu.Unlock()
		for k, current := range b.sshActive {
			if current == s {
				return k
			}
		}
		return ""
	})
	reviewer := Visitor{Principal: settingsManager, ObjectID: guid(55)}
	done := make(chan struct{})
	other := make(chan struct{})
	checkSignal := func() {
		t.Helper()
		select {
		case <-changes:
			changes = b.SSHNoticeChanges()
		case <-time.After(time.Second):
			t.Fatal("notification stream was not invalidated")
		}
	}
	inbox := func(login <-chan struct{}, want string) SSHNotice {
		t.Helper()
		notices, err := b.SSHNotices(reviewer, true, login)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" && len(notices) == 0 {
			return SSHNotice{}
		}
		if len(notices) != 1 || notices[0].Session != id || notices[0].Kind != want ||
			notices[0].User != user.Principal || notices[0].Server != pub.Name || !notices[0].Expires.After(time.Now()) {
			t.Fatalf("want %q, got %+v", want, notices)
		}
		return notices[0]
	}
	checkSignal()
	waiting := inbox(done, "connection")
	if waiting != inbox(other, "connection") {
		t.Fatal("unstable request across browser logins")
	}
	if list, err := b.SSHNotices(user, false, done); err != nil || len(list) != 0 {
		t.Fatal("operator notified of own session", err)
	}
	if _, err := b.SSHNotices(Visitor{Principal: settingsViewer}, true, other); !errors.Is(err, ErrHidden) {
		t.Fatal("unassigned administrator subscribed", err)
	}
	prepare := SSHReviewAction{Action: "prepare"}
	for _, v := range []Visitor{user, {Principal: settingsManager, ObjectID: user.ObjectID}, {Principal: settingsViewer}} {
		if _, err := b.ReviewSSH(v, true, done, id, prepare); !errors.Is(err, ErrHidden) {
			t.Fatal("self or unassigned reviewer", err)
		}
	}
	act := func(in SSHReviewAction, want error) SSHReviewResult {
		t.Helper()
		out, err := b.ReviewSSH(reviewer, true, done, id, in)
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", in.Action, err, want)
		}
		return out
	}
	enrollment := act(prepare, nil)
	if enrollment.Secret == "" || enrollment.QR == "" {
		t.Fatal("missing enrollment")
	}
	code, err := totp.GenerateCode(enrollment.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	act(SSHReviewAction{Action: "join", Code: "bad"}, ErrSSHCode)
	token := act(SSHReviewAction{Action: "join", Code: code}, nil).Token
	if token == "" {
		t.Fatal("no attachment token")
	}
	checkSignal()
	inbox(done, "")
	act(prepare, ErrConflict)
	select {
	case <-targets:
		t.Fatal("admitted before consuming live feed")
	default:
	}
	events, more, err := b.SSHAuditEvents(reviewer, true, id, 0)
	if err != nil || more || len(events) == 0 {
		t.Fatal("missing recording", err)
	}
	if b.SSHReviewProof(id, token, other, 0, events, false) != "" || b.SSHReviewProof(id, token, done, 123, events, false) != "" {
		t.Fatal("unbound proof")
	}
	proof := b.SSHReviewProof(id, token, done, 0, events, false)
	if proof == "" {
		t.Fatal("no proof")
	}
	pulse := SSHReviewAction{Action: "pulse", Token: token, Proof: proof}
	act(pulse, nil)
	act(pulse, ErrConflict)
	var dst sshgate.Target
	select {
	case dst = <-targets:
	case <-time.After(2 * time.Second):
		t.Fatal("no admission")
	}
	if dst.Approve == nil || dst.Observer == nil || !slices.Equal(dst.Policy.Approval, []string{"id"}) {
		t.Fatal("personal policy lost")
	}
	type decision struct {
		approved bool
		err      error
	}
	decisions := make(chan decision, 1)
	ask := func() SSHReviewAction {
		go func() { ok, err := dst.Approve("id -un", ctx.Done()); decisions <- decision{ok, err} }()
		request := waitForReview(t, func() string {
			g := s.review
			g.mu.Lock()
			defer g.mu.Unlock()
			if a := g.pending; a != nil {
				return a.ID
			}
			return ""
		})
		return SSHReviewAction{Action: "approve", Request: request, Token: token}
	}
	first := ask()
	checkSignal()
	notice := inbox(done, "approval")
	inbox(other, "")
	data, _ := json.Marshal(notice)
	for _, hidden := range []string{"id -un", token, proof, first.Request, pub.Target} {
		if bytes.Contains(data, []byte(hidden)) {
			t.Fatal("sensitive field in notification")
		}
	}
	if _, err := b.ReviewSSH(reviewer, true, other, id, first); !errors.Is(err, ErrHidden) {
		t.Fatal("another login accepted", err)
	}
	act(SSHReviewAction{Action: "approve", Token: "other", Request: first.Request}, ErrHidden)
	act(SSHReviewAction{Action: "approve", Token: token, Request: "other"}, ErrConflict)
	act(first, nil)
	if d := <-decisions; !d.approved || d.err != nil {
		t.Fatal("approval", d)
	}
	checkSignal()
	inbox(done, "")
	second := ask()
	checkSignal()
	if next := inbox(done, "approval"); next.ID == notice.ID {
		t.Fatal("new approval reused an old notification")
	}
	act(first, ErrConflict)
	second.Action = "reject"
	act(second, nil)
	if d := <-decisions; d.approved || d.err != nil {
		t.Fatal("rejection", d)
	}
	ask()
	close(done)
	if _, err := b.SSHNotices(reviewer, true, done); !errors.Is(err, ErrHidden) {
		t.Fatal("revoked subscriber", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("reviewer logout left session open")
	}
	if d := <-decisions; d.approved || d.err == nil {
		t.Fatal("approval after logout", d)
	}
	b.finishSSH(s, nil)
	log, err := m.sshAudit.Read(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	var states []string
	for _, e := range log {
		if e.Kind == "approval" {
			states = append(states, e.Status)
			if !bytes.Contains(e.Data, []byte(settingsManager)) || !bytes.Contains(e.Data, []byte("id -un")) {
				t.Fatal("missing approval attribution")
			}
		}
	}
	if !slices.Equal(states, []string{"pending", "approved", "pending", "rejected", "pending", "cancelled"}) {
		t.Fatal(states)
	}
	raw, err := json.Marshal(log)
	if err != nil || bytes.Contains(raw, []byte(enrollment.Secret)) || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(proof)) {
		t.Fatal("private data in journal")
	}
}

func TestSSHFactorPersistenceAndThrottling(t *testing.T) {
	b, v, _, _ := commandSessionFixture(t)
	m := b.Directory
	login := make(chan struct{})
	key, err := m.factor(v, login, true, "")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(key.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.factor(v, make(chan struct{}), false, code); !errors.Is(err, ErrSSHCode) {
		t.Fatal("enrollment borrowed", err)
	}
	if _, err = m.factor(v, login, false, code); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(m.cat.StateDir, "ssh-factor-*"))
	if err != nil || len(files) != 1 {
		t.Fatal("missing factor file", err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil || bytes.Contains(data, []byte(key.Secret)) {
		t.Fatal("unencrypted factor", err)
	}
	reopened := &Manager{cat: m.cat, box: m.box}
	v.Principal = "renamed@LAB.EXAMPLE"
	if result, err := reopened.factor(v, login, true, ""); err != nil || result.Secret != "" || result.QR != "" {
		t.Fatal("reissued enrolled factor", err)
	}
	if _, err = reopened.factor(v, login, false, code); !errors.Is(err, ErrSSHCode) {
		t.Fatal("replayed code", err)
	}
	for range 4 {
		if _, err = reopened.factor(v, login, false, "bad"); !errors.Is(err, ErrSSHCode) {
			t.Fatal(err)
		}
	}
	if _, err = reopened.factor(v, login, false, "bad"); !errors.Is(err, ErrSSHThrottle) {
		t.Fatal("no throttling", err)
	}
}

func TestSSHReviewRevocationDuringOperation(t *testing.T) {
	for _, reason := range []string{"expiry", "group"} {
		t.Run(reason, func(t *testing.T) {
			b, auditor, _, edit := commandSessionFixture(t)
			m := b.Directory
			edit.Servers[0].Groups = []string{guid(2)}
			if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Isolate live revocation from the operator's own group memberships.
			s := &sshSession{ctx: ctx, cancel: cancel, target: edit.Servers[0].Target, visitor: Visitor{Principal: "local:operator", Local: true},
				review: &sshReview{live: true, reviewer: auditor, done: make(chan struct{}), until: time.Now().Add(time.Minute)}}
			id := auditID()
			s.rec = &sshRecording{start: time.Now(), store: m.sshAudit, full: true, base: dbaudit.Event{Session: id, Connection: cardID("server"), Client: "web", User: s.visitor.Principal, Protocol: "ssh"}}
			if err := s.recordSSH(dbaudit.Event{Kind: "open", Status: "connecting", SSHScope: dbaudit.SSHScopeID(s.target)}); err != nil {
				t.Fatal(err)
			}
			if err := s.observerCurrent(m); err != nil {
				t.Fatal("nested group not honored", err)
			}
			if err := s.recordSSH(dbaudit.Event{Kind: "command", Status: "allowed", Data: json.RawMessage(`{"command":"id -un"}`)}); err != nil {
				t.Fatal(err)
			}
			switch reason {
			case "expiry":
				s.review.until = time.Now().Add(-time.Second)
			case "group":
				m.fetch = sshDirectoryFixture(alice(dn(3)))
				if err := m.Sync(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.sshEvent(m, sshgate.Event{Kind: "output", Bytes: []byte("late result")}); err == nil || ctx.Err() == nil {
				t.Fatal("late result delivered")
			}
			b.finishSSH(s, nil)
			log, err := m.sshAudit.Read(id, 0)
			if err != nil || len(log) != 4 || log[2].Status != "lost" || log[3].Rule != "outcome-unknown" || !log[3].Alert || !bytes.Contains(log[3].Data, []byte("id -un")) {
				t.Fatal("missing outcome alert", err)
			}
		})
	}
}

func TestSSHNoticeGroupScopeAndExpiry(t *testing.T) {
	b, auditor, _, edit := commandSessionFixture(t)
	m := b.Directory
	server := &edit.Servers[0]
	server.RequireObserver = true
	server.Groups = []string{guid(2)}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	login := make(chan struct{})
	now := time.Now()
	b.sshActive = map[string]*sshSession{}
	add := func(id, target string, until time.Time) *sshSession {
		s := &sshSession{ctx: t.Context(), visitor: Visitor{Principal: "local:tester", Local: true}, target: target,
			rec:    &sshRecording{base: dbaudit.Event{Session: id, User: "local:tester", Database: "test"}},
			review: &sshReview{until: until}}
		b.sshActive[id] = s
		return s
	}
	add("other", "unassigned.example:22", now.Add(time.Minute))
	add("expired", server.Target, now.Add(-time.Second))
	add("later", server.Target, now.Add(time.Minute))
	first := add("first", server.Target, now.Add(30*time.Second))
	notices, err := b.SSHNotices(auditor, false, login)
	if err != nil || len(notices) != 2 || notices[0].Session != "first" || notices[1].Session != "later" {
		t.Fatal("wrong scopes or order", notices, err)
	}
	first.review.done = login
	first.review.live = true
	first.review.reviewer = auditor
	first.review.pending = &sshApproval{SSHApprovalView: SSHApprovalView{ID: "expired", Command: "id -u", Expires: now.Add(-time.Second)}}
	notices, err = b.SSHNotices(auditor, false, login)
	if err != nil || len(notices) != 1 || notices[0].Session != "later" {
		t.Fatal("expired decision reappeared", notices, err)
	}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err = m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = b.SSHNotices(auditor, false, login); !errors.Is(err, ErrHidden) {
		t.Fatal("membership removal left subscriber active", err)
	}
}

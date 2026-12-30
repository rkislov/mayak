package ad

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

func sshBrokerFixture(t *testing.T) (*Broker, Visitor, Spec) {
	t.Helper()
	m, spec := sshPublicationFixture(t, false)
	if err := m.Edit(t.Context(), Edit{Revision: "initial", Spec: spec, Secret: "fixture-password"}); err != nil {
		t.Fatal(err)
	}
	settings := m.State().Settings
	settings.Enabled = true
	settings.Rules[spec.Key()] = map[string]string{guid(1): "control"}
	if err := m.Save(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	v := Visitor{Principal: login, Authenticated: time.Now()}
	cards, oid := m.Cards(v)
	if len(cards) != 1 || cards[0].ID != cardID(spec.Key()) || oid != guid(1000) {
		t.Fatal("expected one SSH publication from the Finance group")
	}
	v.ObjectID = oid
	b := &Broker{Directory: m}
	t.Cleanup(b.Close)
	return b, v, spec
}

func waitSSHRelease(t *testing.T, b *Broker) {
	t.Helper()
	finished := make(chan struct{})
	go func() {
		b.sshWG.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		b.mu.Lock()
		defer b.mu.Unlock()
		if len(b.ssh) != 0 {
			t.Fatal("SSH admission still registered")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("SSH admission outlived revocation")
	}
}

func TestSSHAdmissionBoundToLogin(t *testing.T) {
	b, visitor, spec := sshBrokerFixture(t)
	id, done := cardID(spec.Key()), make(chan struct{})
	closed := make(chan struct{})
	close(closed)
	deny := func(v Visitor, card string, loginDone <-chan struct{}, native bool) {
		t.Helper()
		a, err := b.IssueSSH(v, card, loginDone, native)
		if !errors.Is(err, ErrHidden) || a != (SSHAdmission{}) {
			t.Fatal("expected denial without credentials", err)
		}
	}
	deny(visitor, id, nil, false)
	deny(visitor, id, closed, false)
	deny(visitor, "missing", done, false)
	deny(visitor, id, done, true) // native listener disabled
	for _, invalid := range []Visitor{
		{Principal: login, Authenticated: visitor.Authenticated},
		{Principal: login, Authenticated: visitor.Authenticated, ObjectID: guid(2000)},
		{Principal: login, Authenticated: time.Unix(1, 0), ObjectID: visitor.ObjectID},
		{Principal: "other@LAB.EXAMPLE", Authenticated: visitor.Authenticated, ObjectID: visitor.ObjectID},
		{Principal: login, Authenticated: visitor.Authenticated, ObjectID: visitor.ObjectID, Local: true},
	} {
		deny(invalid, id, done, false)
	}
	before := time.Now()
	a, err := b.IssueSSH(visitor, id, done, false)
	if err != nil || a.Token == "" || a != (SSHAdmission{Token: a.Token, Expires: a.Expires}) ||
		a.Expires.Before(before.Add(30*time.Second)) || a.Expires.After(time.Now().Add(30*time.Second)) {
		t.Fatal("web admission must only contain a short-lived token", err)
	}
	reject := func(v Visitor, card, token string, loginDone <-chan struct{}, cols int) {
		t.Helper()
		err := b.WebSSH(t.Context(), v, card, token, "127.0.0.1:1234", loginDone, cols, 24,
			func(context.Context, *sshgate.Shell) error {
				t.Fatal("invalid admission reached the terminal")
				return nil
			})
		if !errors.Is(err, ErrHidden) {
			t.Fatal("invalid SSH web admission", err)
		}
	}
	other := visitor
	other.Authenticated = other.Authenticated.Add(time.Second)
	reject(other, id, a.Token, done, 80)
	reject(visitor, id, a.Token, make(chan struct{}), 80)
	reject(visitor, "wrong", a.Token, done, 80)
	reject(visitor, id, a.Token+"x", done, 80)
	reject(visitor, id, a.Token, done, 0)
	if _, err := b.IssueSSH(other, id, make(chan struct{}), false); !errors.Is(err, ErrCapacity) {
		t.Fatal("duplicate admission for the same AD object", err)
	}
	// Hold at the same boundary as WebSSH without dialing a real target.
	b.mu.Lock()
	p, err := b.claimSSH(b.ssh[a.Token])
	b.mu.Unlock()
	if err != nil || p.Spec != spec {
		t.Fatal("valid token consumed by an invalid request", err)
	}
	reject(visitor, id, a.Token, done, 80)
	close(done)
	waitSSHRelease(t, b)
	b.Close()
	deny(visitor, id, make(chan struct{}), false)
}

func TestSSHRevalidateBeforeAndAfterActivation(t *testing.T) {
	for _, reason := range []string{"membership", "policy", "stale", "offline", "replace"} {
		t.Run(reason, func(t *testing.T) {
			b, visitor, spec := sshBrokerFixture(t)
			m := b.Directory
			id, done := cardID(spec.Key()), make(chan struct{})
			a, err := b.IssueSSH(visitor, id, done, false)
			if err != nil {
				t.Fatal(err)
			}
			b.mu.Lock()
			current := b.ssh[a.Token]
			_, err = b.claimSSH(current)
			b.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			// A second, not-yet-consumed admission represents a client
			// between authentication and requesting its interactive shell.
			pending := &sshSession{visitor: visitor, id: id, done: done, instance: current.instance,
				ctx: t.Context(), expires: a.Expires, activated: make(chan struct{})}
			switch reason {
			case "membership":
				g := newGraph()
				if err := g.add(group(1)); err != nil {
					t.Fatal(err)
				}
				g.names[guid(1)] = "Finance"
				if err := g.add(alice()); err != nil {
					t.Fatal(err)
				}
				m.fetch = func(context.Context, connection, time.Duration) (*graph, error) { return g, nil }
				if err := m.Sync(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "policy":
				settings := m.State().Settings
				delete(settings.Rules, spec.Key())
				if err := m.Save(t.Context(), settings); err != nil {
					t.Fatal(err)
				}
				b.Reconcile()
			case "stale":
				m.mu.Lock()
				m.state.Snapshot.Synced = time.Now().Add(-time.Hour)
				m.mu.Unlock()
			case "offline":
				m.fetch = func(context.Context, connection, time.Duration) (*graph, error) {
					return nil, errors.New("offline")
				}
				if m.Sync(t.Context()) == nil {
					t.Fatal("expected AD sync failure")
				}
			case "replace":
				if err := m.Edit(t.Context(), Edit{Revision: m.Inventory().Revision, Original: spec.Key(),
					Spec: spec, Secret: "replacement"}); err != nil {
					t.Fatal(err)
				}
				b.Reconcile()
			}
			b.mu.Lock()
			_, err = b.claimSSH(pending)
			b.mu.Unlock()
			if !errors.Is(err, ErrHidden) {
				t.Fatal("stale authorization consumed", err)
			}
			waitSSHRelease(t, b)
			if current.ctx.Err() == nil {
				t.Fatal("active shell did not receive cancellation")
			}
			next, err := b.IssueSSH(visitor, id, done, false)
			if reason == "replace" {
				if err != nil || next.Token == a.Token {
					t.Fatal("replacement requires a fresh admission", err)
				}
			} else if !errors.Is(err, ErrHidden) {
				t.Fatal("issued a new SSH token without current AD rights", err)
			}
		})
	}
}

func TestSSHNativeAdmissionCapacity(t *testing.T) {
	b, visitor, spec := sshBrokerFixture(t)
	id, done := cardID(spec.Key()), make(chan struct{})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	busy, occupied := reserveNativePort(t)
	cfg := &SSHConfig{Host: "proxy.lab.example", Bind: "127.0.0.1", Ports: []int{occupied}, signer: signer}
	b.Directory.cat.Publisher.SSH = cfg
	if _, err := b.IssueSSH(visitor, id, done, true); !errors.Is(err, ErrCapacity) {
		t.Fatal("occupied port reused", err)
	}
	spare, port := reserveNativePort(t)
	spare.Close()
	cfg.Ports = append(cfg.Ports, port)
	before := time.Now()
	a, err := b.IssueSSH(visitor, id, done, true)
	if err != nil || a.Host != cfg.Host || a.Port != port || a.Username == "" || a.Username == spec.User ||
		a.Code == "" || a.Code == "fixture-password" || a.Token != "" || a.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) ||
		a.Expires.Before(before.Add(2*time.Minute)) || a.Expires.After(time.Now().Add(2*time.Minute)) {
		t.Fatal("invalid native admission metadata", err)
	}
	busy.Close()
	if _, err := b.IssueSSH(visitor, id, done, true); !errors.Is(err, ErrCapacity) {
		t.Fatal("duplicate native session accepted on a spare port", err)
	}
	if _, err := b.IssueSSH(visitor, id, done, false); err != nil {
		t.Fatal("native and web sessions should have independent limits", err)
	}
	close(done)
	waitSSHRelease(t, b)
	next, err := b.IssueSSH(visitor, id, make(chan struct{}), true)
	if err != nil || next.Username == a.Username || next.Code == a.Code {
		t.Fatal("reused native credentials after logout", err)
	}
	// Logging in consumes the code even if the SSH client never opens a PTY.
	connect := func(password string) (*ssh.Client, error) {
		return ssh.Dial("tcp", net.JoinHostPort(cfg.Bind, strconv.Itoa(next.Port)), &ssh.ClientConfig{
			User: next.Username, Auth: []ssh.AuthMethod{ssh.Password(password)},
			HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second,
		})
	}
	if c, err := connect(a.Code); err == nil {
		c.Close()
		t.Fatal("old credentials accepted by a new admission")
	}
	c, err := connect(next.Code)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	waitSSHRelease(t, b)
}

func TestSSHAdmissionExpiryAndTotalLimit(t *testing.T) {
	b, visitor, spec := sshBrokerFixture(t)
	id, done := cardID(spec.Key()), make(chan struct{})
	expired := &sshSession{visitor: visitor, id: id, done: done, ctx: t.Context(),
		expires: time.Now().Add(-time.Second), activated: make(chan struct{})}
	if _, err := b.claimSSH(expired); !errors.Is(err, ErrHidden) {
		t.Fatal("expired token consumed", err)
	}
	// Simulate other active terminals without creating 256 background timers.
	full := Broker{Directory: b.Directory, ssh: make(map[string]*sshSession)}
	for i := range 256 {
		full.ssh[strconv.Itoa(i)] = &sshSession{ctx: t.Context()}
	}
	if _, err := full.IssueSSH(visitor, id, done, false); !errors.Is(err, ErrCapacity) {
		t.Fatal("global SSH limit exceeded", err)
	}
}

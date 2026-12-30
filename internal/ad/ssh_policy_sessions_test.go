package ad

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

// Publish the same immutable snapshot and reconcile under one broker lock as
// the settings writer. No network or disk work is done while holding the lock.
func replaceTestSSHPolicy(b *Broker, enabled bool, target string, p sshgate.Policy) {
	cfg := &sshSettings{Enabled: enabled, Reviewers: []string{"other-reviewer"}, Revision: rand.Text(),
		Servers: []SSHServerPolicy{{Target: target, Policy: p}}}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Directory.sshSettings.Store(cfg)
	b.reconcileSSHPoliciesLocked()
}

func TestSSHPolicyActiveVersion(t *testing.T) {
	b, s, p, d, _ := sshAuditFixture(t, true)
	tgt, err := b.sshTarget(s, p, d, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer b.finishSSH(s, nil)
	check := func(want bool) {
		t.Helper()
		err := tgt.Audit(sshgate.Event{Kind: "input", Code: 3})
		if (err == nil) != want || (s.ctx.Err() == nil) != want {
			t.Fatalf("want active %t, context %v, hook %v", want, s.ctx.Err(), err)
		}
	}
	// Changing just reviewers, the revision, implicit interactive mode or
	// nil versus empty rules must not disconnect anyone.
	replaceTestSSHPolicy(b, true, p.Target, sshgate.Policy{Mode: "interactive", Allow: []string{}, Deny: []string{}, Alert: []string{}})
	check(true)
	replaceTestSSHPolicy(b, true, "another.host:22", sshgate.Policy{Mode: "controlled", Allow: []string{"id"}})
	check(true)
	replaceTestSSHPolicy(b, true, p.Target, sshgate.Policy{Mode: "controlled", Allow: []string{"id"}})
	check(false)
	replaceTestSSHPolicy(b, true, p.Target, sshgate.Policy{Mode: "interactive"})
	check(false)
	waitSSHRelease(t, b)
}

func TestSSHPolicyWebAdmissionAndActivation(t *testing.T) {
	b, v, spec := sshBrokerFixture(t)
	done := make(chan struct{})
	id := cardID(spec.Key())
	issue := func(version string) (SSHAdmission, error) { return b.IssueSSHWithPolicy(v, id, done, false, version) }
	card := func() Card {
		t.Helper()
		cards, _ := b.Directory.Cards(v)
		if len(cards) != 1 {
			t.Fatal("missing SSH card")
		}
		return cards[0]
	}
	if c := card(); c.SSHVersion != "" || c.Recording || c.Controlled {
		t.Fatal("unexpected legacy policy")
	}
	old, err := issue("off")
	if err != nil {
		t.Fatal(err)
	}
	strict := sshgate.Policy{Mode: "controlled", Allow: []string{"date", "id"}, Deny: []string{"date"}, Alert: []string{"id", "uname"}}
	replaceTestSSHPolicy(b, true, spec.Target, strict)
	err = b.WebSSH(t.Context(), v, id, old.Token, "", done, 80, 24, func(context.Context, *sshgate.Shell) error {
		t.Fatal("stale admission reached bridge")
		return nil
	})
	if !errors.Is(err, ErrHidden) {
		t.Fatalf("old token: %v", err)
	}
	if _, err := issue("off"); !errors.Is(err, ErrSSHPolicyChanged) {
		t.Fatalf("old notice: %v", err)
	}
	c := card()
	if c.SSHVersion == "" || !c.Recording || !c.Controlled {
		t.Fatal("missing runtime settings on card")
	}
	a, err := issue(c.SSHVersion)
	if err != nil {
		t.Fatal(err)
	}
	// Reordered rule sets remain identical, including pending admissions.
	reordered := sshgate.Policy{Mode: "controlled", Allow: []string{"id", "date"}, Deny: []string{"date"}, Alert: []string{"uname", "id"}}
	replaceTestSSHPolicy(b, true, spec.Target, reordered)
	if card().SSHVersion != c.SSHVersion {
		t.Fatal("order affected version")
	}
	b.mu.Lock()
	s := b.ssh[a.Token]
	if s == nil {
		b.mu.Unlock()
		t.Fatal("unchanged admission discarded")
	}
	p, err := b.claimSSH(s)
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The claim succeeded but the caller has not yet captured the target.
	// An update followed by a rollback must not revive this admission.
	reordered.Deny = nil
	replaceTestSSHPolicy(b, true, spec.Target, reordered)
	replaceTestSSHPolicy(b, true, spec.Target, strict)
	if _, err := b.sshTarget(s, p, s.destination, 80, 24); !errors.Is(err, ErrHidden) || s.rec != nil {
		t.Fatalf("stale activation: %v", err)
	}
	waitSSHRelease(t, b)
	// A new admission obtains the actual runtime policy and callback.
	a, err = issue(c.SSHVersion)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	s = b.ssh[a.Token]
	p, err = b.claimSSH(s)
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	target, err := b.sshTarget(s, p, s.destination, 80, 24)
	if err != nil || target.Audit == nil || target.Policy.Mode != "controlled" || len(target.Policy.Deny) != 1 {
		t.Fatal("incorrect live target policy", err)
	}
	defer b.finishSSH(s, nil)
	replaceTestSSHPolicy(b, false, spec.Target, sshgate.Policy{Mode: "interactive"})
	if s.ctx.Err() == nil {
		t.Fatal("disabling full recording did not interrupt session")
	}
	waitSSHRelease(t, b)
}

func TestSSHPolicyNativePending(t *testing.T) {
	b, v, spec := sshBrokerFixture(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	l, port := reserveNativePort(t)
	l.Close()
	b.Directory.cat.Publisher.SSH = &SSHConfig{Host: "localhost", Bind: "127.0.0.1", Ports: []int{port}, signer: signer}
	a, err := b.IssueSSHWithPolicy(v, cardID(spec.Key()), make(chan struct{}), true, "off")
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(a.Port)), &ssh.ClientConfig{
		User: a.Username, Auth: []ssh.AuthMethod{ssh.Password(a.Code)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Authenticated but still waiting to request the PTY and shell.
	replaceTestSSHPolicy(b, true, spec.Target, sshgate.Policy{Mode: "interactive"})
	waitSSHRelease(t, b)
	if ch, err := client.NewSession(); err == nil {
		ch.Close()
		t.Fatal("old native admission still connected")
	}
}

func TestSSHPolicyMenuAgent(t *testing.T) {
	b, _, spec := sshBrokerFixture(t)
	m := b.Directory
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	m.cat.Publisher.SSH = &SSHConfig{Host: "localhost", MenuPort: 12022, signer: signer}
	spec.Auth = "agent"
	if err := m.Edit(t.Context(), Edit{Original: spec.Key(), Revision: m.Inventory().Revision, Spec: spec}); err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(t.TempDir(), "users.json")
	if err := localuser.Init(users, "viewer", rand.Text()); err != nil {
		t.Fatal(err)
	}
	m.Local, err = localuser.Open(users)
	if err != nil {
		t.Fatal(err)
	}
	list := m.Local.List()
	if err := m.Local.Edit(localuser.Edit{Revision: list.Revision, ID: list.Users[0].ID, Admin: true,
		Grants: []string{m.publications[spec.Key()].Instance}, PublicKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey()))}); err != nil {
		t.Fatal(err)
	}
	v := Visitor{Local: true, ObjectID: m.Local.List().Users[0].ID, Principal: "local:viewer"}
	makeSession := func() *sshSession {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		return &sshSession{menu: true, visitor: v, id: cardID(spec.Key()), done: ctx.Done(), ctx: ctx, cancel: cancel, activated: make(chan struct{})}
	}
	cards, _ := m.Cards(v)
	if len(cards) != 1 || !cards[0].Agent || m.SSHMenuInfo(v)["recording"] != false {
		t.Fatal("missing agent publication")
	}
	replaceTestSSHPolicy(b, true, spec.Target, sshgate.Policy{Mode: "controlled", Allow: []string{"id"}})
	if _, _, err := b.registerMenuSSH(makeSession(), cards[0]); !errors.Is(err, ErrSSHPolicyChanged) {
		t.Fatal("stale menu accepted", err)
	}
	cards, _ = m.Cards(v)
	if !cards[0].Controlled || m.SSHMenuInfo(v)["recording"] != true {
		t.Fatal("wrong new menu mode")
	}
	waiting, active := makeSession(), makeSession()
	if _, _, err := b.registerMenuSSH(waiting, cards[0]); err != nil {
		t.Fatal(err)
	}
	p, _, err := b.registerMenuSSH(active, cards[0])
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := b.sshTarget(active, p, active.destination, 80, 24)
	if err != nil || tgt.Auth != "agent" || tgt.Policy.Mode != "controlled" || tgt.Audit == nil {
		t.Fatal("agent policy not applied", err)
	}
	defer b.finishSSH(active, nil)
	replaceTestSSHPolicy(b, true, spec.Target, sshgate.Policy{Mode: "controlled", Allow: []string{"uname"}})
	if waiting.ctx.Err() == nil || active.ctx.Err() == nil {
		t.Fatal("waiting or active agent was not revoked")
	}
	if _, err := b.sshTarget(waiting, p, waiting.destination, 80, 24); !errors.Is(err, ErrHidden) {
		t.Fatalf("waiting agent resumed: %v", err)
	}
}

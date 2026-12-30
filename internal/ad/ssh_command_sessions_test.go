package ad

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

// The primary group controls access to the target, independent of the two
// groups that restrict which commands the operator may issue there.
func commandSessionFixture(t *testing.T) (*Broker, Visitor, Spec, SSHSettingsEdit) {
	t.Helper()
	b, v, spec := sshBrokerFixture(t)
	m := b.Directory
	m.fetch = sshDirectoryFixture(alice(dn(1)))
	s := m.State().Settings
	s.Rules[spec.Key()] = map[string]string{guid(513): "control"}
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	b.DomainAdmins = []string{settingsManager}
	view, err := b.SSHConfiguration(settingsManager)
	if err != nil {
		t.Fatal(err)
	}
	edit := sshSettingsChange(view, settingsManager)
	edit.Servers[0].RequireCommandRule = true
	edit.Servers[0].CommandRules = []SSHCommandRule{
		{Kind: "group", Subject: guid(2), Allow: []string{"id"}, Deny: []string{}},
		{Kind: "group", Subject: guid(3), Allow: []string{"uptime"}, Deny: []string{}},
	}
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil {
		t.Fatal(err)
	}
	edit.Revision = saved.Revision
	return b, v, spec, edit
}

func commandCard(t *testing.T, m *Manager, v Visitor) Card {
	t.Helper()
	cards, id := m.Cards(v)
	if id == "" || len(cards) != 1 || !cards[0].Controlled || cards[0].SSHVersion == "" {
		t.Fatal("expected a controlled target with a current grant")
	}
	return cards[0]
}

func TestSSHCommandBeforeNextDirectoryTick(t *testing.T) {
	b, v, _, _ := commandSessionFixture(t)
	m := b.Directory
	card := commandCard(t, m, v)
	initial := v
	initial.ObjectID = ""
	if commandCard(t, m, initial).SSHVersion != card.SSHVersion {
		t.Fatal("initial SSO lookup did not use the granted object ID")
	}
	// Deliberately omit the periodic watcher. The audit callback itself
	// must prevent dispatch even when the last successful check was recent.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session := &sshSession{visitor: v, id: card.ID, ctx: ctx, cancel: cancel, done: ctx.Done()}
	p, binding, ok := session.bind(m)
	if !ok || binding.version != card.SSHVersion {
		t.Fatal("card version differs from admission")
	}
	target, err := b.sshTarget(session, p, session.destination, 80, 24)
	if err != nil || target.Audit == nil || target.BeforeCommand == nil || !slices.Equal(target.Policy.Allow, []string{"id"}) {
		t.Fatal("nested group not applied to executor", err)
	}
	defer b.finishSSH(session, nil)
	command := sshgate.Event{Kind: "command", Status: "allowed", Command: "id -un"}
	if err := target.Audit(command); err != nil || target.BeforeCommand() != nil {
		t.Fatal(err)
	}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commandCard(t, m, v).SSHVersion == card.SSHVersion {
		t.Fatal("new group kept old operation version")
	}
	if err := target.Audit(command); !errors.Is(err, ErrHidden) || ctx.Err() == nil {
		t.Fatal("stale command could reach executor before watcher tick", err)
	}
	if _, err := b.IssueSSHWithPolicy(v, card.ID, make(chan struct{}), false, card.SSHVersion); !errors.Is(err, ErrSSHPolicyChanged) {
		t.Fatal("old notice still authorized a new terminal", err)
	}
}

func TestSSHCommandRevokesQuietAndPending(t *testing.T) {
	b, v, _, edit := commandSessionFixture(t)
	m := b.Directory
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ln, port := reserveNativePort(t)
	ln.Close()
	m.cat.Publisher.SSH = &SSHConfig{Host: "localhost", Bind: "127.0.0.1", Ports: []int{port}, signer: signer}
	card := commandCard(t, m, v)
	done := make(chan struct{})
	web, err := b.IssueSSHWithPolicy(v, card.ID, done, false, card.SSHVersion)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.IssueSSHWithPolicy(v, card.ID, done, true, card.SSHVersion); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	session := b.ssh[web.Token]
	p, err := b.claimSSH(session)
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.sshTarget(session, p, session.destination, 80, 24); err != nil {
		t.Fatal(err)
	}
	defer b.finishSSH(session, nil)
	// A change for a different group must not affect either admission.
	edit.Servers[0].CommandRules[1].Deny = []string{"id"}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	count := len(b.ssh)
	b.mu.Unlock()
	if count != 2 || session.ctx.Err() != nil || commandCard(t, m, v).SSHVersion != card.SSHVersion {
		t.Fatal("unrelated command assignment disrupted this operator")
	}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	// No command, traffic or explicit broker reconciliation.
	waitSSHRelease(t, b)
	if session.ctx.Err() == nil || commandCard(t, m, v).SSHVersion == card.SSHVersion {
		t.Fatal("quiet web or pending native grant survived a group change")
	}
}

func TestSSHCommandLocalMenu(t *testing.T) {
	b, adUser, spec, edit := commandSessionFixture(t)
	m := b.Directory
	path := filepath.Join(t.TempDir(), "local.json")
	if err := localuser.Init(path, "viewer", rand.Text()); err != nil {
		t.Fatal(err)
	}
	users, err := localuser.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m.Local = users
	list := users.List()
	if err := users.Edit(localuser.Edit{Revision: list.Revision, ID: list.Users[0].ID, Admin: true,
		Grants: []string{m.publications[spec.Key()].Instance}}); err != nil {
		t.Fatal(err)
	}
	local := Visitor{Local: true, Principal: "local:viewer", ObjectID: users.List().Users[0].ID}
	groupCard := commandCard(t, m, adUser)
	blockedCard := commandCard(t, m, local)
	view, err := b.SSHConfiguration(settingsManager)
	if err != nil {
		t.Fatal(err)
	}
	edit.Revision = view.Revision
	edit.Servers[0].CommandRules = append(edit.Servers[0].CommandRules,
		SSHCommandRule{Kind: "local", Subject: local.Principal, Allow: []string{"uptime"}, Deny: []string{}})
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil {
		t.Fatal(err)
	}
	card := commandCard(t, m, local)
	if groupCard.SSHVersion == card.SSHVersion || blockedCard.SSHVersion == card.SSHVersion ||
		commandCard(t, m, adUser).SSHVersion != groupCard.SSHVersion {
		t.Fatal("command lists did not follow individual identities")
	}
	makeSession := func() *sshSession {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		return &sshSession{menu: true, visitor: local, id: card.ID, done: ctx.Done(), ctx: ctx, cancel: cancel, activated: make(chan struct{})}
	}
	if _, _, err := b.registerMenuSSH(makeSession(), blockedCard); !errors.Is(err, ErrSSHPolicyChanged) {
		t.Fatal("stale local menu selection accepted", err)
	}
	session := makeSession()
	p, _, err := b.registerMenuSSH(session, card)
	if err != nil {
		t.Fatal(err)
	}
	target, err := b.sshTarget(session, p, session.destination, 80, 24)
	if err != nil || !slices.Equal(target.Policy.Allow, []string{"uptime"}) {
		t.Fatal("local menu did not use personal command list", err)
	}
	defer b.finishSSH(session, nil)
	edit.Revision = saved.Revision
	edit.Servers[0].CommandRules[2].Allow = []string{"id"}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal(err)
	}
	if session.ctx.Err() == nil || commandCard(t, m, local).SSHVersion != groupCard.SSHVersion {
		t.Fatal("local rule did not invalidate the menu or match an equivalent effective policy")
	}
	waitSSHRelease(t, b)
}

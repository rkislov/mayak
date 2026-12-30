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

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
)

const (
	settingsManager = "manager@LAB.EXAMPLE"
	settingsViewer  = "auditor@LAB.EXAMPLE"
)

func sshSettingsFixture(t *testing.T) (*Broker, Spec) {
	t.Helper()
	b, _, spec := sshBrokerFixture(t)
	b.DomainAdmins = []string{settingsManager, settingsViewer}
	p := b.Directory.cat.Publisher
	other := p.Destinations[0]
	other.Target = "standby.lab.example:22"
	p.Destinations = append(p.Destinations, other)
	return b, spec
}

func sshSettingsView(t *testing.T, b *Broker) SSHSettingsView {
	t.Helper()
	v, err := b.SSHConfiguration(settingsManager)
	if err != nil || len(v.Servers) != 2 || v.Revision == "" {
		t.Fatal("cannot read SSH configuration", err)
	}
	return v
}

func sshSettingsChange(v SSHSettingsView, reviewers ...string) SSHSettingsEdit {
	enabled := true
	e := SSHSettingsEdit{Revision: v.Revision, Enabled: &enabled, Reviewers: reviewers}
	for _, server := range v.Servers {
		e.Servers = append(e.Servers, SSHServerPolicy{Target: server.Target, Policy: sshgate.Policy{
			Mode: "interactive", Allow: []string{}, Deny: []string{}, Alert: []string{},
		}})
	}
	e.Servers[0].Mode = "controlled"
	e.Servers[0].Allow = []string{"id", "uptime"}
	e.Servers[0].Alert = []string{"uptime"}
	return e
}

func sshSettingsFile(t *testing.T, m *Manager) stored {
	t.Helper()
	raw, err := os.ReadFile(m.path())
	if err != nil {
		t.Fatal(err)
	}
	var saved stored
	if json.Unmarshal(raw, &saved) != nil || len(saved.SSHSettings) == 0 ||
		bytes.Contains(raw, []byte(settingsViewer)) || bytes.Contains(raw, []byte("controlled")) ||
		bytes.Contains(raw, []byte("uptime")) {
		t.Fatal("SSH settings were omitted or saved in plaintext")
	}
	return saved
}

func TestSSHSettingsEncryptedPersistence(t *testing.T) {
	b, spec := sshSettingsFixture(t)
	m := b.Directory
	original := sshSettingsView(t, b)
	if original.Enabled || original.Required || !slices.Equal(original.Servers[0].Names, []string{spec.Name}) {
		t.Fatal("unexpected catalog defaults")
	}
	for _, s := range original.Servers {
		if s.Allow == nil || s.Deny == nil || s.Alert == nil || s.Names == nil {
			t.Fatal("empty lists must round-trip as arrays in the editor")
		}
	}
	edit := sshSettingsChange(original, settingsViewer)
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil || saved.Revision == original.Revision || !saved.Enabled || !m.sshReviewer(settingsViewer) ||
		m.sshReviewer(settingsManager) {
		t.Fatal("reviewer selection was not applied", err)
	}
	sealed := sshSettingsFile(t, m).SSHSettings
	// Neither the input nor a returned view may retain writable slices of
	// the policy used by later admissions.
	edit.Servers[0].Allow[0] = "date"
	saved.Servers[0].Allow[1] = "uname"
	saved.Reviewers[0] = settingsManager
	check := func(m *Manager) {
		t.Helper()
		on, first := m.sshAccess(m.cat.Publisher.Destinations[0])
		other, second := m.sshAccess(m.cat.Publisher.Destinations[1])
		if !on || !other || first.Mode != "controlled" || !slices.Equal(first.Allow, []string{"id", "uptime"}) ||
			!slices.Equal(first.Alert, []string{"uptime"}) || second.Mode != "interactive" ||
			!m.sshReviewer(settingsViewer) || m.sshReviewer(settingsManager) {
			t.Fatal("incorrect SSH rules or reviewers")
		}
		if !bytes.Equal(sshSettingsFile(t, m).SSHSettings, sealed) {
			t.Fatal("unrelated change rewrote the encrypted configuration")
		}
	}
	check(m)
	stale := sshSettingsChange(saved, settingsManager)
	spec.Name = "Renamed terminal"
	if err := m.Edit(t.Context(), Edit{Revision: m.Inventory().Revision, Original: spec.Key(), Spec: spec}); err != nil {
		t.Fatal(err)
	}
	check(m)
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, stale); !errors.Is(err, ErrConflict) {
		t.Fatal("stale publication revision accepted", err)
	}
	if err := m.Save(t.Context(), m.State().Settings); err != nil {
		t.Fatal(err)
	}
	check(m)
	b.Close()
	restored, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	reopened := &Broker{Directory: restored, DomainAdmins: b.DomainAdmins}
	t.Cleanup(reopened.Close)
	check(restored)
	if got := sshSettingsView(t, reopened); !slices.Equal(got.Servers[0].Names, []string{spec.Name}) {
		t.Fatal("renamed connection was not retained")
	}
	reopened.Close()
	corrupted := sshSettingsFile(t, restored)
	corrupted.SSHSettings[0] ^= 1
	if err := restored.persist(corrupted); err != nil {
		t.Fatal(err)
	}
	if _, err := newManager(m.cat, realm); err == nil {
		t.Fatal("altered SSH settings accepted on restart")
	}
}

func TestSSHSettingsObserverBinding(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	file := filepath.Join(t.TempDir(), "local.json")
	if err := localuser.Init(file, "admin", "initial-test-password"); err != nil {
		t.Fatal(err)
	}
	users, err := localuser.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	m.Local = users
	const observer = "local:observer"
	add := func() Visitor {
		t.Helper()
		if err := users.Edit(localuser.Edit{Revision: users.List().Revision, Username: "observer", Password: "observer-test-password"}); err != nil {
			t.Fatal(err)
		}
		for _, user := range users.List().Users {
			if user.Username == "observer" {
				return Visitor{Local: true, Principal: observer, ObjectID: user.ID}
			}
		}
		t.Fatal("missing local observer")
		return Visitor{}
	}
	old := add()
	edit := sshSettingsChange(sshSettingsView(t, b), observer)
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil || !m.SSHObserver(old) || !m.sshReviewer(observer) ||
		m.SSHObserver(Visitor{Principal: observer, ObjectID: old.ObjectID}) ||
		m.SSHObserver(Visitor{Local: true, Principal: "local:admin", ObjectID: old.ObjectID}) {
		t.Fatal("observer identity was not checked", err)
	}
	b.Close()
	reloaded, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.Local = users
	m = reloaded
	b = &Broker{Directory: m, DomainAdmins: b.DomainAdmins}
	t.Cleanup(b.Close)
	if !m.SSHObserver(old) || !m.sshReviewer(observer) {
		t.Fatal("bound identity lost after restart")
	}
	if err := users.Edit(localuser.Edit{Revision: users.List().Revision, ID: old.ObjectID, Remove: true}); err != nil {
		t.Fatal(err)
	}
	fresh := add()
	current := sshSettingsView(t, b)
	if old.ObjectID == fresh.ObjectID || m.SSHObserver(old) || m.SSHObserver(fresh) || m.sshReviewer(observer) ||
		slices.Contains(current.Reviewers, observer) {
		t.Fatal("recreated username inherited access to SSH recordings")
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, sshSettingsChange(saved, observer)); !errors.Is(err, ErrConflict) {
		t.Fatal("stale account roster granted access", err)
	}
	granted, err := b.SaveSSHConfiguration(t.Context(), settingsManager, sshSettingsChange(current, observer))
	if err != nil || !m.SSHObserver(fresh) || m.SSHObserver(old) {
		t.Fatal("explicit assignment did not bind the new identity", err)
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, sshSettingsChange(granted, settingsViewer)); err != nil ||
		m.SSHObserver(fresh) || m.sshReviewer(observer) || !m.sshReviewer(settingsViewer) {
		t.Fatal("observer revocation did not take effect", err)
	}
}

func TestSSHSettingsValidation(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	m.cat.Publisher.SSHAudit = &SSHAuditConfig{Reviewers: []string{settingsViewer}, Managers: []string{settingsManager}}
	base := sshSettingsView(t, b)
	if !base.Required || !base.Enabled {
		t.Fatal("mandatory recording ignored")
	}
	if _, err := b.SSHConfiguration(settingsViewer); !errors.Is(err, ErrHidden) {
		t.Fatal("reviewer obtained management access", err)
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsViewer, sshSettingsChange(base, settingsViewer)); !errors.Is(err, ErrHidden) {
		t.Fatal("reviewer changed own assignment", err)
	}
	for name, modify := range map[string]func(*SSHSettingsEdit){
		"missing flag":       func(e *SSHSettingsEdit) { e.Enabled = nil },
		"mandatory":          func(e *SSHSettingsEdit) { *e.Enabled = false; e.Servers[0].Policy = e.Servers[1].Policy },
		"empty reviewers":    func(e *SSHSettingsEdit) { e.Reviewers = []string{} },
		"unknown reviewer":   func(e *SSHSettingsEdit) { e.Reviewers[0] = "local:unknown" },
		"duplicate reviewer": func(e *SSHSettingsEdit) { e.Reviewers = append(e.Reviewers, settingsViewer) },
		"missing server":     func(e *SSHSettingsEdit) { e.Servers = e.Servers[:1] },
		"duplicate server":   func(e *SSHSettingsEdit) { e.Servers[0].Target = e.Servers[1].Target },
		"substituted host":   func(e *SSHSettingsEdit) { e.Servers[0].Target = "outside.lab.example:22" },
		"substituted port":   func(e *SSHSettingsEdit) { e.Servers[0].Target = "shell.lab.example:2222" },
		"partial policy":     func(e *SSHSettingsEdit) { e.Servers[0].Deny = nil },
		"unknown operation":  func(e *SSHSettingsEdit) { e.Servers[0].Allow = []string{"other"} },
	} {
		t.Run(name, func(t *testing.T) {
			edit := sshSettingsChange(base, settingsViewer)
			modify(&edit)
			if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err == nil {
				t.Fatal("invalid configuration accepted")
			}
			if got := sshSettingsView(t, b); got.Revision != base.Revision || m.sshSettings.Load() != nil {
				t.Fatal("rejected update altered the current configuration")
			}
		})
	}
}

func TestSSHSettingsAtomicUpdateAndJournal(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	base := sshSettingsView(t, b)
	change := sshSettingsChange(base, settingsViewer)
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, change)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, change); !errors.Is(err, ErrConflict) {
		t.Fatal("stale SSH revision accepted", err)
	}
	next := sshSettingsChange(saved, settingsManager)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.SaveSSHConfiguration(ctx, settingsManager, next); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled update accepted", err)
	}
	before := sshSettingsFile(t, m).SSHSettings
	dir := m.cat.StateDir
	m.cat.StateDir = filepath.Join(dir, "missing")
	_, err = b.SaveSSHConfiguration(t.Context(), settingsManager, next)
	m.cat.StateDir = dir
	if !errors.Is(err, ErrSSHAudit) {
		t.Fatal("persistence failure was ignored", err)
	}
	check := func() {
		t.Helper()
		view := sshSettingsView(t, b)
		if view.Revision != saved.Revision || m.sshReviewer(settingsManager) || !m.sshReviewer(settingsViewer) ||
			!bytes.Equal(sshSettingsFile(t, m).SSHSettings, before) {
			t.Fatal("failed save changed the live or persistent snapshot")
		}
	}
	check()
	summary, err := m.sshAudit.List(false)
	if err != nil || len(summary) == 0 {
		t.Fatal("missing policy journal", err)
	}
	var statuses []string
	var ids []string
	for _, session := range slices.Backward(summary) {
		events, err := m.sshAudit.Read(session.Session, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if event.Kind != "policy" || event.User != settingsManager || event.Protocol != "ssh" ||
				event.Data != nil || event.Alert != (event.Status == "error") || event.Connection == "" {
				t.Fatal("incorrect policy event")
			}
			statuses = append(statuses, event.Status)
			ids = append(ids, event.Connection)
		}
	}
	if !slices.Equal(statuses, []string{"pending", "ok", "pending", "error"}) ||
		ids[0] != ids[1] || ids[2] != ids[3] || ids[0] == ids[2] {
		t.Fatal("missing policy intent or completion", statuses)
	}
	m.sshAudit.Close()
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, next); !errors.Is(err, ErrSSHAudit) {
		t.Fatal("configuration saved without a working journal", err)
	}
	check()
}

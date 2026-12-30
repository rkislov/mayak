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

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
)

const (
	settingsManager = "manager@LAB.EXAMPLE"
	settingsViewer  = "auditor@LAB.EXAMPLE"
)

func adminReviews(m *Manager, name string) bool {
	return len(m.sshRights(Visitor{Principal: name}, true)) > 0
}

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
	e := SSHSettingsEdit{Revision: v.Revision, Enabled: &enabled}
	for _, server := range v.Servers {
		e.Servers = append(e.Servers, SSHServerPolicy{Target: server.Target, Reviewers: slices.Clone(reviewers), Groups: []string{}, CommandRules: []SSHCommandRule{}, Policy: sshgate.Policy{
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
	if err != nil || saved.Revision == original.Revision || !saved.Enabled || !adminReviews(m, settingsViewer) ||
		adminReviews(m, settingsManager) {
		t.Fatal("reviewer selection was not applied", err)
	}
	sealed := sshSettingsFile(t, m).SSHSettings
	// Neither the input nor a returned view may retain writable slices of
	// the policy used by later admissions.
	edit.Servers[0].Allow[0] = "date"
	saved.Servers[0].Allow[1] = "uname"
	saved.Servers[0].Reviewers[0] = settingsManager
	check := func(m *Manager) {
		t.Helper()
		on, first := m.sshAccess(m.cat.Publisher.Destinations[0])
		other, second := m.sshAccess(m.cat.Publisher.Destinations[1])
		if !on || !other || first.Mode != "controlled" || !slices.Equal(first.Allow, []string{"id", "uptime"}) ||
			!slices.Equal(first.Alert, []string{"uptime"}) || second.Mode != "interactive" ||
			!adminReviews(m, settingsViewer) || adminReviews(m, settingsManager) {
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
	if err != nil || !m.SSHObserver(old) || len(m.sshRights(old, true)) == 0 ||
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
	if !m.SSHObserver(old) || len(m.sshRights(old, true)) == 0 {
		t.Fatal("bound identity lost after restart")
	}
	if err := users.Edit(localuser.Edit{Revision: users.List().Revision, ID: old.ObjectID, Remove: true}); err != nil {
		t.Fatal(err)
	}
	fresh := add()
	current := sshSettingsView(t, b)
	if old.ObjectID == fresh.ObjectID || m.SSHObserver(old) || m.SSHObserver(fresh) || len(m.sshRights(old, true)) > 0 ||
		slices.Contains(current.Servers[0].Reviewers, observer) {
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
		m.SSHObserver(fresh) || len(m.sshRights(old, true)) > 0 || !adminReviews(m, settingsViewer) {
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
		"empty reviewers":    func(e *SSHSettingsEdit) { e.Servers[0].Reviewers = []string{} },
		"unknown reviewer":   func(e *SSHSettingsEdit) { e.Servers[0].Reviewers[0] = "local:unknown" },
		"duplicate reviewer": func(e *SSHSettingsEdit) { e.Servers[0].Reviewers = append(e.Servers[0].Reviewers, settingsViewer) },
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
		if view.Revision != saved.Revision || adminReviews(m, settingsManager) || !adminReviews(m, settingsViewer) ||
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

func TestSSHSettingsUpgradeScope(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	base := sshSettingsView(t, b)
	first, second := base.Servers[0].Target, base.Servers[1].Target
	// This is the pre-upgrade encrypted schema, with no server-level
	// reviewers. Only the first server existed when this snapshot was saved.
	plain, err := json.Marshal(map[string]any{
		"Revision": "legacy", "Enabled": true, "Reviewers": []string{settingsViewer},
		"Servers": []map[string]any{{"target": first, "mode": "interactive"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.restoreSSHSettings(m.box.Seal(nil, nil, plain, []byte(settingsDomain))); err != nil {
		t.Fatal(err)
	}
	upgraded := sshSettingsView(t, b)
	v := Visitor{Principal: settingsViewer}
	if !slices.Equal(upgraded.Servers[0].Reviewers, []string{settingsViewer}) || len(upgraded.Servers[1].Reviewers) != 0 ||
		!m.sshRights(v, true)[dbaudit.SSHScopeID(first)] || m.sshRights(v, true)[dbaudit.SSHScopeID(second)] || m.SSHObserver(v) {
		t.Fatal("legacy upgrade lost the existing reviewer or granted a new target or non-administrator")
	}
	change := sshSettingsChange(upgraded, settingsManager)
	change.Servers[1].Reviewers = []string{settingsViewer}
	view, err := b.SaveSSHConfiguration(t.Context(), settingsManager, change)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate recordings taken by the previous version, including a
	// metadata-only connection with no reliable server identifier.
	for _, host := range []string{first, second, ""} {
		var data json.RawMessage
		if host != "" {
			data, _ = json.Marshal(map[string]string{"target": host})
		}
		if err := m.sshAudit.Append(dbaudit.Event{Session: cardID(host), Kind: "open", Data: data}); err != nil {
			t.Fatal(err)
		}
		if err := m.sshAudit.Append(dbaudit.Event{Session: cardID(host), Kind: "output", Data: json.RawMessage(`{"bytes":"YQ=="}`)}); err != nil {
			t.Fatal(err)
		}
	}
	view.Servers[0].Reviewers[0] = settingsViewer
	change.Servers[0].Reviewers[0] = settingsViewer
	check := func(b *Broker) {
		t.Helper()
		summary, err := b.SSHAuditPage(v, true, "")
		if err != nil || !summary.CanStop || len(summary.Content) != 1 || !summary.Content[cardID(second)] {
			t.Fatal("administrator content not scoped", err)
		}
		for _, host := range []string{first, second, ""} {
			events, _, err := b.SSHAuditEvents(v, true, cardID(host), 1)
			if err != nil || len(events) != 1 || (events[0].Data != nil) != (host == second) || events[0].SSHScope != "" {
				t.Fatal("wrong content access in archived tail", host, err)
			}
		}
	}
	check(b)
	b.Close()
	restored, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	reopened := &Broker{Directory: restored, DomainAdmins: b.DomainAdmins}
	t.Cleanup(reopened.Close)
	check(reopened)
}

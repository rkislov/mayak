package ad

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/rkislov/mayak/internal/sshgate/operation"
)

func TestSSHCommandCatalogScope(t *testing.T) {
	b, v, _, edit := commandSessionFixture(t)
	m := b.Directory
	original := commandCard(t, m, v)
	s := &edit.Servers[0]
	s.Catalog = operation.Catalog{{Name: "uptime", Variants: operation.Variants{"-p"}}}
	save := func() SSHSettingsView {
		t.Helper()
		view, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
		if err != nil {
			t.Fatal(err)
		}
		edit.Revision = view.Revision
		return view
	}
	save()
	if commandCard(t, m, v).SSHVersion != original.SSHVersion {
		t.Fatal("unrelated group lost session")
	}
	s.Catalog = append(s.Catalog, operation.Entry{Name: "id", Variants: operation.Variants{"-un", "-u"}})
	saved := save()
	changed := commandCard(t, m, v)
	if changed.SSHVersion == original.SSHVersion {
		t.Fatal("old parameters still current")
	}
	if _, err := b.IssueSSHWithPolicy(v, changed.ID, make(chan struct{}), false, original.SSHVersion); !errors.Is(err, ErrSSHPolicyChanged) {
		t.Fatal("stale policy admission", err)
	}
	slices.Reverse(s.Catalog[1].Variants)
	save()
	if commandCard(t, m, v).SSHVersion != changed.SSHVersion {
		t.Fatal("ordering revoked rights")
	}
	s.Catalog[1].Variants[0] = ""
	saved.Servers[0].Catalog[0].Variants[0] = ""
	if commandCard(t, m, v).SSHVersion != changed.SSHVersion {
		t.Fatal("mutable configuration escaped")
	}
	s.Allow = append(s.Allow, "ops-health")
	s.Catalog = append(s.Catalog, operation.Entry{Name: "ops-health", Variants: operation.Variants{"--short"}})
	s.CommandRules[0].Allow = []string{"ops-health"}
	saved = save()
	if !slices.Equal(saved.Servers[0].Catalog.Lookup("ops-health").Variants, operation.Variants{"--short"}) {
		t.Fatal("custom operation lost")
	}
	m.mu.RLock()
	_, policy := m.sshEffectiveAccessLocked(m.cat.Publisher.Destinations[0], v)
	m.mu.RUnlock()
	if !slices.Equal(policy.Allow, []string{"ops-health"}) {
		t.Fatal("nested AD rule lost")
	}
	if _, _, ok := policy.Catalog.Match("ops-health --short"); !ok {
		t.Fatal("allowed variant missing")
	}
	if _, _, ok := policy.Catalog.Match("ops-health"); ok {
		t.Fatal("unlisted variant available")
	}
	b.Close()
	restored, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	defer (&Broker{Directory: restored}).Close()
	if _, _, ok := restored.sshSettings.Load().Servers[0].Catalog.Match("ops-health --short"); !ok {
		t.Fatal("lost after restart")
	}
}

func TestSSHCommandCatalogMigration(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	edit := sshSettingsChange(sshSettingsView(t, b), settingsViewer)
	restore := func(version int) error {
		raw, err := json.Marshal(sshSettings{Version: version, Revision: "old", Enabled: true, Servers: edit.Servers})
		if err != nil {
			t.Fatal(err)
		}
		return m.restoreSSHSettings(m.box.Seal(nil, nil, raw, []byte(settingsDomain)))
	}
	if err := restore(3); err != nil {
		t.Fatal(err)
	}
	view := sshSettingsView(t, b)
	s := view.Servers[0]
	if len(s.Catalog) != 2 || !s.Catalog.Covers(s.Allow) {
		t.Fatal("old allow list not pinned")
	}
	if _, _, ok := s.Catalog.Match("id -un"); !ok {
		t.Fatal("lost old grant")
	}
	if err := restore(4); err == nil {
		t.Fatal("new snapshot without catalog allowed")
	}
	edit.Servers[0].Allow = []string{"free"}
	if err := restore(3); err == nil {
		t.Fatal("pre-upgrade snapshot granted new operation")
	}
}

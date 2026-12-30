package ad

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
)

func commandsFor(t *testing.T, m *Manager, i int, v Visitor, want ...string) {
	t.Helper()
	m.mu.RLock()
	on, p := m.sshEffectiveAccessLocked(m.cat.Publisher.Destinations[i], v)
	m.mu.RUnlock()
	if !on || p.Mode != "controlled" || p.Validate() != nil {
		t.Fatal("not a valid controlled policy", p)
	}
	var got []string
	for _, name := range p.Allow {
		if !slices.Contains(p.Deny, name) {
			got = append(got, name)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("host %d: allowed %v, want %v", i, got, want)
	}
}

func TestSSHCommandLocalScopeAndRotation(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	file := filepath.Join(t.TempDir(), "users.json")
	if err := localuser.Init(file, "ops", "only-for-policy-tests"); err != nil {
		t.Fatal(err)
	}
	users, err := localuser.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	m.Local = users
	v := Visitor{Local: true, Principal: "local:ops", ObjectID: users.List().Users[0].ID}
	base := sshSettingsView(t, b)
	edit := sshSettingsChange(base, settingsViewer)
	one, two := &edit.Servers[0], &edit.Servers[1]
	one.CommandRules = []SSHCommandRule{{Kind: "local", Subject: v.Principal, Allow: []string{"id"}, Deny: []string{"reboot"}}}
	two.Policy = one.Policy
	two.CommandRules = []SSHCommandRule{{Kind: "local", Subject: v.Principal, Allow: []string{}, Deny: []string{"id"}}}
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil {
		t.Fatal(err)
	}
	records, err := m.sshAudit.List(false)
	if err != nil || len(records) != 1 {
		t.Fatal("missing policy action", err)
	}
	logged, err := m.sshAudit.Read(records[0].Session, 0)
	if err != nil || len(logged) != 2 {
		t.Fatal("missing policy delta", err)
	}
	msg := logged[1].Message
	for _, name := range []string{one.Target, two.Target, v.Principal, "запретить reboot", "разрешить только id"} {
		if !strings.Contains(msg, name) {
			t.Fatal("command history omitted", name)
		}
	}
	if strings.Contains(msg, v.ObjectID) {
		t.Fatal("audit exposed account version")
	}
	if m.SSHObserver(v) {
		t.Fatal("command restrictions granted audit access")
	}
	if cards, _ := m.Cards(v); len(cards) > 0 {
		t.Fatal("command rules granted terminal access")
	}
	saved.Servers[0].CommandRules[0].Allow[0] = "uptime"
	edit.Servers[1].CommandRules[0].Deny[0] = "uptime"
	commandsFor(t, m, 0, v, "id")
	commandsFor(t, m, 1, v, "uptime")
	raw, err := os.ReadFile(m.path())
	if err != nil || bytes.Contains(raw, []byte(v.Principal)) || bytes.Contains(raw, []byte("reboot")) {
		t.Fatal("rules leaked to plaintext settings", err)
	}
	b.Close()
	m, err = newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	m.Local = users
	b = &Broker{Directory: m, DomainAdmins: b.DomainAdmins}
	t.Cleanup(b.Close)
	commandsFor(t, m, 0, v, "id")
	commandsFor(t, m, 1, v, "uptime")
	if err := users.Edit(localuser.Edit{Revision: users.List().Revision, ID: v.ObjectID, Admin: true}); err != nil {
		t.Fatal(err)
	}
	v.ObjectID = users.List().Users[0].ID
	commandsFor(t, m, 0, v)
	commandsFor(t, m, 1, v)
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, sshSettingsChange(saved, settingsViewer)); !errors.Is(err, ErrConflict) {
		t.Fatal("old editor could rebind command grants", err)
	}
	fresh := sshSettingsView(t, b)
	rebind := SSHSettingsEdit{Enabled: &fresh.Enabled, Revision: fresh.Revision}
	for _, s := range fresh.Servers {
		if !s.CommandRules[0].Obsolete {
			t.Fatal("stale login not marked")
		}
		rebind.Servers = append(rebind.Servers, s.SSHServerPolicy)
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, rebind); err == nil {
		t.Fatal("implicit rebind")
	}
	for i := range rebind.Servers {
		rebind.Servers[i].CommandRules[0].Obsolete = false
	}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, rebind); err != nil {
		t.Fatal(err)
	}
	commandsFor(t, m, 0, v, "id")
	commandsFor(t, m, 1, v, "uptime")
}

func TestSSHCommandGroupsUnionAndDenials(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	m.fetch = sshDirectoryFixture(alice(dn(1), dn(3)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	v := Visitor{Principal: login, ObjectID: guid(1000), Authenticated: time.Now()}
	edit := sshSettingsChange(sshSettingsView(t, b), settingsViewer)
	one, two := &edit.Servers[0], &edit.Servers[1]
	one.Policy = sshgate.Policy{Mode: "controlled", Allow: []string{"id", "uname", "uptime", "date"}, Deny: []string{"date"}, Alert: []string{"id"}}
	two.Policy = one.Policy
	one.CommandRules = []SSHCommandRule{
		{Kind: "group", Subject: guid(2), Allow: []string{"id", "date"}, Deny: []string{}},
		{Kind: "group", Subject: guid(3), Allow: []string{"uname", "uptime"}, Deny: []string{"id"}},
		{Kind: "group", Subject: guid(4), Allow: []string{}, Deny: []string{"uptime"}},
	}
	two.CommandRules = []SSHCommandRule{
		{Kind: "group", Subject: guid(2), Allow: []string{"id"}, Deny: []string{}},
		{Kind: "group", Subject: guid(3), Allow: []string{"uname"}, Deny: []string{}},
	}
	two.RequireCommandRule = true
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil {
		t.Fatal(err)
	}
	commandsFor(t, m, 0, v, "uname")
	commandsFor(t, m, 1, v, "id", "uname")
	m.fetch = sshDirectoryFixture(alice(dn(1)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	commandsFor(t, m, 0, v, "id")
	commandsFor(t, m, 1, v, "id")
	// The primary group still matches a deny-only rule on server one.
	m.fetch = sshDirectoryFixture(alice())
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	commandsFor(t, m, 0, v, "id", "uname")
	commandsFor(t, m, 1, v)
	other := Visitor{Local: true, ObjectID: "other", Principal: "local:other"}
	commandsFor(t, m, 0, other, "id", "uname", "uptime")
	commandsFor(t, m, 1, other)
	m.mu.Lock()
	m.state.Error = "offline"
	m.mu.Unlock()
	commandsFor(t, m, 0, v)
	commandsFor(t, m, 0, other, "id", "uname", "uptime")
	offline := sshSettingsView(t, b)
	if !offline.GroupsStale || saved.Revision == offline.Revision {
		t.Fatal("offline directory not recognized")
	}
	edit.Revision = offline.Revision
	one.CommandRules[0].Allow = []string{"date"}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err == nil {
		t.Fatal("edited offline assignment")
	}
	one.CommandRules[0].Allow = []string{"id", "date"}
	if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err != nil {
		t.Fatal("cannot retain offline assignment", err)
	}
}

func TestSSHCommandValidation(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	view := sshSettingsView(t, b)
	for name, invalid := range map[string]func(*SSHServerPolicy, *SSHCommandRule){
		"missing": func(s *SSHServerPolicy, r *SSHCommandRule) { s.CommandRules = nil },
		"empty mandatory": func(s *SSHServerPolicy, r *SSHCommandRule) {
			s.CommandRules = []SSHCommandRule{}
			s.RequireCommandRule = true
		},
		"missing list":     func(s *SSHServerPolicy, r *SSHCommandRule) { r.Deny = nil },
		"empty":            func(s *SSHServerPolicy, r *SSHCommandRule) { r.Allow = []string{} },
		"viewer alias":     func(s *SSHServerPolicy, r *SSHCommandRule) { r.Subject = settingsViewer; r.Kind = "local" },
		"unknown":          func(s *SSHServerPolicy, r *SSHCommandRule) { r.Subject = guid(99) },
		"wrong type":       func(s *SSHServerPolicy, r *SSHCommandRule) { r.Kind = "admin" },
		"repeated subject": func(s *SSHServerPolicy, r *SSHCommandRule) { s.CommandRules = append(s.CommandRules, *r) },
		"repeated name":    func(s *SSHServerPolicy, r *SSHCommandRule) { r.Allow = []string{"id", "id"} },
		"outside baseline": func(s *SSHServerPolicy, r *SSHCommandRule) { r.Allow = []string{"date"} },
		"arguments":        func(s *SSHServerPolicy, r *SSHCommandRule) { r.Deny = []string{"id -u"} },
		"interactive":      func(s *SSHServerPolicy, r *SSHCommandRule) { s.Mode = "interactive"; s.Allow = []string{} },
		"too many names": func(s *SSHServerPolicy, r *SSHCommandRule) {
			s.Deny = []string{"date"}
			for i := range 128 {
				r.Deny = append(r.Deny, fmt.Sprintf("name%d", i))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			edit := sshSettingsChange(view, settingsViewer)
			s := &edit.Servers[0]
			s.CommandRules = []SSHCommandRule{{Kind: "group", Subject: guid(1), Allow: []string{"id"}, Deny: []string{}}}
			invalid(s, &s.CommandRules[0])
			if _, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit); err == nil || b.Directory.sshSettings.Load() != nil {
				t.Fatal("invalid command scope applied")
			}
		})
	}
}

func TestSSHCommandLegacySettings(t *testing.T) {
	b, _ := sshSettingsFixture(t)
	m := b.Directory
	first := m.cat.Publisher.Destinations[0]
	raw, err := json.Marshal(map[string]any{"Revision": "prior", "Version": 2, "Enabled": true,
		"Servers": []map[string]any{{"target": first.Target, "mode": "controlled", "allow": []string{"id"}, "reviewers": []string{settingsViewer}, "groups": []string{}}}})
	if err != nil {
		t.Fatal(err)
	}
	restore := func(data []byte) error {
		return m.restoreSSHSettings(m.box.Seal(nil, nil, data, []byte(settingsDomain)))
	}
	if err := restore(raw); err != nil {
		t.Fatal(err)
	}
	s := sshSettingsView(t, b).Servers[0]
	if s.CommandRules == nil || len(s.CommandRules) > 0 || s.RequireCommandRule {
		t.Fatal("incorrect legacy defaults")
	}
	commandsFor(t, m, 0, Visitor{}, "id")
	if err := restore([]byte(strings.Replace(string(raw), `"Version":2`, `"Version":3`, 1))); err == nil {
		t.Fatal("new settings missing rules accepted")
	}
}

package ad

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rkislov/mayak/internal/dbaudit"
)

func sshDirectoryFixture(user *ldap.Entry) func(context.Context, connection, time.Duration) (*graph, error) {
	return func(ctx context.Context, _ connection, _ time.Duration) (*graph, error) {
		entries := []*ldap.Entry{
			group(1, dn(2)), group(2, dn(1)), group(3),
			group(513, dn(4)), group(4),
		}
		for i, entry := range entries {
			entry.Attributes = append(entry.Attributes,
				ldap.NewEntryAttribute("sAMAccountName", []string{fmt.Sprintf("Audit-%d", i+1)}))
		}
		return readGraph(ctx, "DC=lab,DC=example", func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return result(append(entries, user)...), nil
		})
	}
}

func TestSSHAuditGroupDirectory(t *testing.T) {
	m := testManager(t)
	m.fetch = sshDirectoryFixture(alice(dn(1), dn(99)))
	v := Visitor{Principal: login, Authenticated: time.Now(), ObjectID: guid(1000)}
	deny := func() {
		t.Helper()
		if _, stale := m.sshGroupOptions(); !stale || len(m.sshAuditGroups(v)) != 0 {
			t.Fatal("unavailable directory allowed SSH group assignments")
		}
	}
	deny()
	s := m.State().Settings
	s.Enabled = true
	if _, err := m.Preview(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	options, stale := m.sshGroupOptions()
	if stale || len(options) != 5 || options[0].ID != guid(1) || options[0].Name != "Audit-1" {
		t.Fatal("missing synchronization options")
	}
	options[0].ID = guid(9)
	if options, _ = m.sshGroupOptions(); options[0].ID != guid(1) {
		t.Fatal("exposed mutable group list")
	}
	want := map[string]bool{guid(1): true, guid(2): true, guid(513): true, guid(4): true}
	if !maps.Equal(m.sshAuditGroups(v), want) {
		t.Fatal("expected direct, nested and primary groups without unresolved memberOf")
	}
	if m.PortalObjectID(v) != "" {
		t.Fatal("directory membership alone must not grant access")
	}
	for _, invalid := range []Visitor{
		{Principal: login, Authenticated: v.Authenticated},
		{Principal: login, Authenticated: v.Authenticated, ObjectID: guid(1)},
		{Principal: login, Authenticated: v.Authenticated, ObjectID: v.ObjectID, Local: true},
		{Principal: "alice@OTHER.EXAMPLE", Authenticated: v.Authenticated, ObjectID: v.ObjectID},
		{Principal: login, Authenticated: time.Unix(1, 0), ObjectID: v.ObjectID},
	} {
		if len(m.sshAuditGroups(invalid)) != 0 {
			t.Fatal("unverified account inherited group rights")
		}
	}
	for attr, value := range map[string]string{
		"userAccountControl": "514", "msDS-User-Account-Control-Computed": "16", "accountExpires": "133485408000000000",
	} {
		user := alice(dn(1))
		for _, a := range user.Attributes {
			if a.Name == attr {
				a.Values[0] = value
			}
		}
		m.fetch = sshDirectoryFixture(user)
		if err := m.Sync(t.Context()); err != nil || len(m.sshAuditGroups(v)) != 0 {
			t.Fatal("inactive account inherited a grant", attr, err)
		}
	}
	m.fetch = sshDirectoryFixture(alice(dn(1)))
	if err := m.Sync(t.Context()); err != nil || !maps.Equal(m.sshAuditGroups(v), want) {
		t.Fatal("directory refresh", err)
	}
	m.mu.Lock()
	m.state.Snapshot.Synced = time.Now().Add(-time.Hour)
	m.mu.Unlock()
	deny()
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	m.fetch = func(context.Context, connection, time.Duration) (*graph, error) { return nil, errors.New("offline") }
	if m.Sync(t.Context()) == nil {
		t.Fatal("unexpected success")
	}
	deny()
	s = m.State().Settings
	s.Enabled = false
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	deny()
}

func TestSSHAuditGroupScope(t *testing.T) {
	m, spec := sshPublicationFixture(t, false)
	b := &Broker{Directory: m}
	t.Cleanup(b.Close)
	p := m.cat.Publisher
	second := p.Destinations[0]
	second.Target = "standby.lab.example:22"
	p.Destinations = append(p.Destinations, second)
	m.fetch = sshDirectoryFixture(alice(dn(1)))
	s := m.State().Settings
	s.Enabled = true
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	const admin = "manager@LAB.EXAMPLE"
	view, err := b.SSHConfiguration(admin)
	if err != nil || len(view.Servers) != 2 || view.GroupsStale || len(view.Groups) != 5 {
		t.Fatal("expected current directory and two SSH targets", err)
	}
	enabled := true
	edit := SSHSettingsEdit{Enabled: &enabled, Revision: view.Revision}
	for _, server := range view.Servers {
		server.Groups = []string{guid(2)}
		if server.Target == second.Target {
			server.Groups = []string{guid(3)}
		}
		edit.Servers = append(edit.Servers, server.SSHServerPolicy)
	}
	saved, err := b.SaveSSHConfiguration(t.Context(), admin, edit)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range p.Destinations {
		data, _ := json.Marshal(map[string]string{"target": d.Target})
		e := dbaudit.Event{Session: cardID(d.Target), Protocol: "ssh", Kind: "open", Data: data}
		if err := m.sshAudit.Append(e); err != nil {
			t.Fatal(err)
		}
		e.Kind, e.Data, e.Alert = "denied", nil, true
		if err := m.sshAudit.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	v := Visitor{Principal: login, Authenticated: time.Now()}
	v.ObjectID = m.PortalObjectID(v)
	if cards, _ := m.Cards(v); len(cards) != 0 || v.ObjectID != guid(1000) || !m.SSHObserver(v) {
		t.Fatal("expected an audit-only identity")
	}
	check := func(allowed, hidden string) {
		t.Helper()
		page, err := b.SSHAuditPage(v, false, "")
		if err != nil || len(page.Sessions) != 1 || page.Sessions[0].Session != cardID(allowed) ||
			len(page.Alerts) != 1 || page.Alerts[0].Session != cardID(allowed) {
			t.Fatal("audit page outside assigned group scope", err)
		}
		if _, _, err := b.SSHAuditEvents(v, false, cardID(hidden), 1); !errors.Is(err, ErrHidden) {
			t.Fatal("unassigned server readable by direct ID", err)
		}
		if events, _, err := b.SSHAuditEvents(v, false, cardID(allowed), 0); err != nil || len(events) != 2 || events[0].Data == nil {
			t.Fatal("missing authorized session", err)
		}
	}
	check(spec.Target, second.Target)
	m.fetch = func(context.Context, connection, time.Duration) (*graph, error) { return nil, errors.New("offline") }
	if m.Sync(t.Context()) == nil || m.SSHObserver(v) {
		t.Fatal("expected prompt revocation on an incomplete sync")
	}
	if _, _, err := b.SSHAuditEvents(v, false, cardID(spec.Target), 1); !errors.Is(err, ErrHidden) {
		t.Fatal("active tail still readable after failed sync", err)
	}
	edit.Revision = saved.Revision
	if _, err := b.SaveSSHConfiguration(t.Context(), admin, edit); !errors.Is(err, ErrConflict) {
		t.Fatal("saved a stale directory snapshot", err)
	}
	offline, err := b.SSHConfiguration(admin)
	if err != nil || !offline.GroupsStale {
		t.Fatal("offline directory not marked stale", err)
	}
	edit.Revision = offline.Revision
	edit.Servers[0].Groups, edit.Servers[1].Groups = edit.Servers[1].Groups, edit.Servers[0].Groups
	if _, err := b.SaveSSHConfiguration(t.Context(), admin, edit); err == nil {
		t.Fatal("allowed offline movement of group rights to another server")
	}
	edit.Servers[0].Groups, edit.Servers[1].Groups = edit.Servers[1].Groups, edit.Servers[0].Groups
	if _, err := b.SaveSSHConfiguration(t.Context(), admin, edit); err != nil {
		t.Fatal("cannot retain exact existing assignments", err)
	}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(second.Target, spec.Target)
	recreated := alice(dn(3))
	recreated.DN = dn(2000)
	m.fetch = sshDirectoryFixture(recreated)
	if err := m.Sync(t.Context()); err != nil || m.SSHObserver(v) || m.PortalObjectID(v) != "" {
		t.Fatal("old session inherited group privileges of a new account", err)
	}
	if _, _, err := b.SSHAuditEvents(v, false, cardID(second.Target), 0); !errors.Is(err, ErrHidden) {
		t.Fatal("replaced account retained archive access", err)
	}
}
